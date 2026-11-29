import os
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
import config

app = Flask(__name__)
app.config.from_object(config)
db = SQLAlchemy(app)

from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

CORS(
    app,
    origins=[o.strip() for o in os.getenv(
        "CORS_ORIGINS", "http://localhost:3000,http://localhost:5173,http://127.0.0.1:5500"
    ).split(",")],
    expose_headers=["Content-Disposition"],  # lets the frontend read the download filename
)

limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")

# limits are read per request from env so tests (and production) can tune them
LOGIN_LIMIT = lambda: os.getenv("LOGIN_LIMIT", "10 per minute")
REGISTER_LIMIT = lambda: os.getenv("REGISTER_LIMIT", "5 per hour")
PASSWORD_LIMIT = lambda: os.getenv("PASSWORD_LIMIT", "10 per minute")
UPLOAD_LIMIT = lambda: os.getenv("UPLOAD_LIMIT", "30 per hour")

@app.errorhandler(429)
def too_many_requests(e):
    return jsonify(error="too many requests, slow down"), 429


# imported after db exists to avoid a circular import
from models import User
from security.hashing import hash_password, verify_password
from security.rsa import generate_keys
from security.keymanagement import (
    private_key_to_pem,
    public_key_to_pem,
    pem_to_private_key,
    pem_to_public_key,
    encrypt_private_pem,
    decrypt_private_pem,
)

import uuid
from functools import wraps
from flask import g
from werkzeug.utils import secure_filename
from models import File, FileKey, AuditLog
from security.auth import generate_token, verify_token
from security.encryption import encrypt_bytes
from security.hashing import sha256_bytes
from security.rsa import encrypt_aes_key


import io
import hmac
from flask import send_file
from cryptography.fernet import InvalidToken
from cryptography.exceptions import InvalidTag
from security.encryption import decrypt_bytes
from security.rsa import decrypt_aes_key


app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB upload cap
STORAGE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "storage")
os.makedirs(STORAGE_DIR, exist_ok=True)

JWT_SECRET = os.getenv("JWT_SECRET")

@app.route("/")
def home():
    return "Secure File Sharing Platform is running!"

@app.route("/register", methods=["POST"])
@limiter.limit(REGISTER_LIMIT)
def register():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not username or len(password) < 8:
        return jsonify(error="username required, password must be 8+ chars"), 400
    if User.query.filter_by(username=username).first():
        return jsonify(error="username already taken"), 409

    private_key, public_key = generate_keys()
    encrypted_pem, salt = encrypt_private_pem(private_key_to_pem(private_key), password)

    user = User(
        username=username,
        password_hash=hash_password(password).decode(),
        public_key=public_key_to_pem(public_key).decode(),
        encrypted_private_key=encrypted_pem,
        pbkdf2_salt=salt,
    )
    db.session.add(user)
    db.session.commit()
    return jsonify(message="registered", user_id=user.id), 201


@app.route("/login", methods=["POST"])
@limiter.limit(LOGIN_LIMIT)
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    user = User.query.filter_by(username=username).first()
    if not user or not verify_password(password, user.password_hash.encode()):
        return jsonify(error="invalid credentials"), 401

    return jsonify(token=generate_token(user.id, JWT_SECRET))

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return jsonify(error="missing token"), 401
        user_id = verify_token(header[7:], JWT_SECRET)
        if user_id is None:
            return jsonify(error="invalid or expired token"), 401
        user = db.session.get(User, user_id)
        if user is None:
            return jsonify(error="user not found"), 401
        g.user = user
        return f(*args, **kwargs)
    return wrapper


@app.route("/upload", methods=["POST"])
@login_required
@limiter.limit(UPLOAD_LIMIT)
def upload():
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify(error="no file provided"), 400
    filename = secure_filename(uploaded.filename)
    if not filename:
        return jsonify(error="invalid filename"), 400

    data = uploaded.read()
    aes_key, nonce, ciphertext = encrypt_bytes(data, filename)
    wrapped_key = encrypt_aes_key(aes_key, pem_to_public_key(g.user.public_key.encode()))

    storage_name = uuid.uuid4().hex + ".enc"
    storage_path = os.path.join(STORAGE_DIR, storage_name)
    with open(storage_path, "wb") as f:
        f.write(ciphertext)

    try:
        record = File(
            owner_id=g.user.id,
            filename=filename,
            storage_path=storage_name,
            nonce=nonce,
            sha256_hash=sha256_bytes(data),
        )
        db.session.add(record)
        db.session.flush()  # assigns record.id
        db.session.add(FileKey(file_id=record.id, user_id=g.user.id, wrapped_key=wrapped_key, role="owner"))
        db.session.add(AuditLog(user_id=g.user.id, file_id=record.id, action="upload"))
        db.session.commit()
    except Exception:
        db.session.rollback()
        os.remove(storage_path)
        raise

    return jsonify(message="uploaded", file_id=record.id, filename=filename, sha256=record.sha256_hash), 201
@app.route("/download/<int:file_id>", methods=["POST"])
@login_required
@limiter.limit(PASSWORD_LIMIT)
def download(file_id):
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")

    # no key row for this user means no access; 404 so file existence isn't leaked
    file_key = FileKey.query.filter_by(file_id=file_id, user_id=g.user.id).first()
    record = db.session.get(File, file_id)
    if not file_key or not record:
        return jsonify(error="file not found"), 404

    try:
        private_pem = decrypt_private_pem(
            bytes(g.user.encrypted_private_key), password, bytes(g.user.pbkdf2_salt)
        )
    except InvalidToken:
        db.session.add(AuditLog(user_id=g.user.id, file_id=file_id, action="download_denied"))
        db.session.commit()
        return jsonify(error="wrong password"), 403

    private_key = pem_to_private_key(private_pem)
    aes_key = decrypt_aes_key(bytes(file_key.wrapped_key), private_key)

    with open(os.path.join(STORAGE_DIR, record.storage_path), "rb") as f:
        ciphertext = f.read()

    try:
        plaintext = decrypt_bytes(aes_key, bytes(record.nonce), ciphertext, record.filename)
    except InvalidTag:
        db.session.add(AuditLog(user_id=g.user.id, file_id=file_id, action="integrity_failure"))
        db.session.commit()
        return jsonify(error="file failed integrity check (tampered or corrupted)"), 422

    if not hmac.compare_digest(sha256_bytes(plaintext), record.sha256_hash):
        return jsonify(error="SHA-256 mismatch"), 422

    db.session.add(AuditLog(user_id=g.user.id, file_id=file_id, action="download"))
    db.session.commit()
    return send_file(io.BytesIO(plaintext), as_attachment=True, download_name=record.filename)

@app.route("/files", methods=["GET"])
@login_required
def list_files():
    rows = (
        db.session.query(File, FileKey.role)
        .join(FileKey, FileKey.file_id == File.id)
        .filter(FileKey.user_id == g.user.id)
        .order_by(File.id)
        .all()
    )
    return jsonify(files=[
        {"file_id": f.id, "filename": f.filename, "role": role, "created_at": f.created_at.isoformat()}
        for f, role in rows
    ])


@app.route("/share/<int:file_id>", methods=["POST"])
@login_required
@limiter.limit(PASSWORD_LIMIT)
def share(file_id):
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    target_name = data.get("username", "").strip()

    # only the owner can share
    owner_key = FileKey.query.filter_by(file_id=file_id, user_id=g.user.id, role="owner").first()
    if not owner_key:
        return jsonify(error="file not found"), 404

    recipient = User.query.filter_by(username=target_name).first()
    if not recipient:
        return jsonify(error="recipient not found"), 404
    if recipient.id == g.user.id:
        return jsonify(error="cannot share a file with yourself"), 400
    if FileKey.query.filter_by(file_id=file_id, user_id=recipient.id).first():
        return jsonify(error="already shared with this user"), 409

    try:
        private_pem = decrypt_private_pem(
            bytes(g.user.encrypted_private_key), password, bytes(g.user.pbkdf2_salt)
        )
    except InvalidToken:
        db.session.add(AuditLog(user_id=g.user.id, file_id=file_id, action="share_denied"))
        db.session.commit()
        return jsonify(error="wrong password"), 403

    # unwrap the AES key with the owner's private key, re-wrap it for the recipient
    aes_key = decrypt_aes_key(bytes(owner_key.wrapped_key), pem_to_private_key(private_pem))
    wrapped = encrypt_aes_key(aes_key, pem_to_public_key(recipient.public_key.encode()))

    db.session.add(FileKey(file_id=file_id, user_id=recipient.id, wrapped_key=wrapped, role="viewer"))
    db.session.add(AuditLog(user_id=g.user.id, file_id=file_id, action=f"share:{recipient.username}"))
    db.session.commit()
    return jsonify(message=f"shared with {recipient.username}", role="viewer"), 201

@app.route("/share/<int:file_id>/<username>", methods=["DELETE"])
@login_required
def revoke(file_id, username):
    owner_key = FileKey.query.filter_by(file_id=file_id, user_id=g.user.id, role="owner").first()
    if not owner_key:
        return jsonify(error="file not found"), 404

    target = User.query.filter_by(username=username).first()
    if not target:
        return jsonify(error="user not found"), 404
    if target.id == g.user.id:
        return jsonify(error="cannot revoke the owner's own access"), 400

    key = FileKey.query.filter_by(file_id=file_id, user_id=target.id).first()
    if not key:
        return jsonify(error="file is not shared with this user"), 404

    db.session.delete(key)
    db.session.add(AuditLog(user_id=g.user.id, file_id=file_id, action=f"revoke:{target.username}"))
    db.session.commit()
    return jsonify(message=f"access revoked for {target.username}")


@app.route("/audit/<int:file_id>", methods=["GET"])
@login_required
def audit(file_id):
    owner_key = FileKey.query.filter_by(file_id=file_id, user_id=g.user.id, role="owner").first()
    if not owner_key:
        return jsonify(error="file not found"), 404

    rows = (
        db.session.query(AuditLog, User.username)
        .join(User, User.id == AuditLog.user_id)
        .filter(AuditLog.file_id == file_id)
        .order_by(AuditLog.id)
        .all()
    )
    return jsonify(events=[
        {"user": name, "action": a.action, "timestamp": a.timestamp.isoformat()}
        for a, name in rows
    ])



@app.route("/files/<int:file_id>", methods=["DELETE"])
@login_required
def delete_file(file_id):
    owner_key = FileKey.query.filter_by(file_id=file_id, user_id=g.user.id, role="owner").first()
    record = db.session.get(File, file_id)
    if not owner_key or not record:
        return jsonify(error="file not found"), 404

    path = os.path.join(STORAGE_DIR, record.storage_path) if record.storage_path else None

    # destroying every wrapped key makes the data unrecoverable even if a copy of the blob survives
    FileKey.query.filter_by(file_id=file_id).delete()
    record.storage_path = ""
    record.filename = "[deleted]"
    db.session.add(AuditLog(user_id=g.user.id, file_id=file_id, action="delete"))
    db.session.commit()

    if path:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    return jsonify(message="file deleted")


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")