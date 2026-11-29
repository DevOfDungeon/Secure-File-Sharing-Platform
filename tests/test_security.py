import io
import os
from datetime import datetime, timedelta, timezone

import jwt


# ---------- authentication ----------

def test_register_rejects_short_password(client):
    r = client.post("/register", json={"username": "dave", "password": "short"})
    assert r.status_code == 400


def test_register_rejects_duplicate_username(client, users):
    r = client.post("/register", json={"username": "alice", "password": "another-password-9"})
    assert r.status_code == 409


def test_login_wrong_password_and_unknown_user(client, users):
    assert client.post("/login", json={"username": "alice", "password": "wrong-password"}).status_code == 401
    assert client.post("/login", json={"username": "nobody", "password": "whatever-123"}).status_code == 401


def test_protected_routes_require_token(client):
    assert client.post("/upload").status_code == 401
    assert client.get("/files").status_code == 401
    assert client.post("/download/1", json={"password": "x"}).status_code == 401
    assert client.post("/share/1", json={"username": "bob", "password": "x"}).status_code == 401
    assert client.get("/audit/1").status_code == 401


def _forged(appmod, **kwargs):
    payload = {"user_id": 1, "exp": datetime.now(timezone.utc) + timedelta(hours=1)}
    payload.update(kwargs.pop("payload", {}))
    return jwt.encode(payload, kwargs.pop("key", appmod.JWT_SECRET), **kwargs)


def test_expired_token_rejected(appmod, client):
    token = _forged(appmod, payload={"exp": datetime.now(timezone.utc) - timedelta(seconds=10)}, algorithm="HS256")
    assert client.get("/files", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_token_signed_with_wrong_secret_rejected(appmod, client):
    token = _forged(appmod, key="attacker-secret-" + "y" * 32, algorithm="HS256")
    assert client.get("/files", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_alg_none_token_rejected(appmod, client):
    token = jwt.encode({"user_id": 1, "exp": datetime.now(timezone.utc) + timedelta(hours=1)}, None, algorithm="none")
    assert client.get("/files", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_garbage_token_rejected(client):
    assert client.get("/files", headers={"Authorization": "Bearer not.a.jwt"}).status_code == 401


# ---------- storage / crypto ----------

def test_upload_download_roundtrip(upload, download):
    content = b"hello secure world \x00\x01\x02 binary too"
    fid = upload(content=content)
    r = download("alice", fid)
    assert r.status_code == 200
    assert r.data == content


def test_file_on_disk_is_ciphertext(appmod, upload):
    marker = b"PLAINTEXT-MARKER-12345"
    fid = upload(content=marker)
    from models import File
    with appmod.app.app_context():
        rec = appmod.db.session.get(File, fid)
        with open(os.path.join(appmod.STORAGE_DIR, rec.storage_path), "rb") as f:
            blob = f.read()
    assert marker not in blob
    assert len(blob) == len(marker) + 16  # AES-GCM adds a 16-byte tag


def test_private_key_and_password_not_stored_in_plaintext(appmod, users):
    from models import User
    with appmod.app.app_context():
        u = User.query.filter_by(username="alice").first()
        assert b"PRIVATE KEY" not in bytes(u.encrypted_private_key)
        assert u.password_hash.startswith("$2")
        assert "PRIVATE" not in u.public_key
        assert users["alice"]["password"] not in u.password_hash


def test_filename_is_sanitised(client, users):
    r = client.post(
        "/upload",
        headers=users["alice"]["headers"],
        data={"file": (io.BytesIO(b"x"), "../../evil.txt")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 201
    name = r.get_json()["filename"]
    assert "/" not in name and "\\" not in name and not name.startswith(".")


def test_upload_without_file_rejected(client, users):
    assert client.post("/upload", headers=users["alice"]["headers"]).status_code == 400


def test_oversized_upload_rejected(client, users):
    big = io.BytesIO(b"0" * (17 * 1024 * 1024))
    r = client.post("/upload", headers=users["alice"]["headers"],
                    data={"file": (big, "big.bin")}, content_type="multipart/form-data")
    assert r.status_code == 413


# ---------- integrity ----------

def test_tampered_ciphertext_is_detected(appmod, upload, download, audit_actions):
    fid = upload(content=b"do not tamper with me")
    from models import File
    with appmod.app.app_context():
        path = os.path.join(appmod.STORAGE_DIR, appmod.db.session.get(File, fid).storage_path)
    with open(path, "rb") as f:
        blob = bytearray(f.read())
    blob[0] ^= 0xFF
    with open(path, "wb") as f:
        f.write(blob)

    assert download("alice", fid).status_code == 422
    assert "integrity_failure" in audit_actions(fid)


# ---------- access control ----------

def test_wrong_password_cannot_download(upload, download, audit_actions):
    fid = upload()
    assert download("alice", fid, password="not-my-password").status_code == 403
    assert "download_denied" in audit_actions(fid)


def test_unshared_user_cannot_download(upload, download):
    fid = upload()
    assert download("bob", fid).status_code == 404


def test_nonexistent_file_returns_404(download):
    assert download("alice", 999999).status_code == 404


def test_unshared_user_cannot_see_file_in_list(client, users, upload):
    fid = upload()
    ids = [f["file_id"] for f in client.get("/files", headers=users["bob"]["headers"]).get_json()["files"]]
    assert fid not in ids


# ---------- sharing ----------

def test_share_lets_recipient_download_with_own_password(upload, share, download):
    content = b"for bob's eyes"
    fid = upload(content=content)
    assert share("alice", fid, "bob").status_code == 201
    r = download("bob", fid)
    assert r.status_code == 200 and r.data == content


def test_each_user_gets_a_different_wrapped_key(appmod, upload, share):
    fid = upload()
    share("alice", fid, "bob")
    from models import FileKey
    with appmod.app.app_context():
        keys = FileKey.query.filter_by(file_id=fid).all()
        assert len(keys) == 2
        assert keys[0].wrapped_key != keys[1].wrapped_key
        assert {k.role for k in keys} == {"owner", "viewer"}
        assert all(len(bytes(k.wrapped_key)) == 512 for k in keys)


def test_share_requires_correct_owner_password(upload, share):
    fid = upload()
    assert share("alice", fid, "bob", password="wrong-password").status_code == 403


def test_share_edge_cases(upload, share):
    fid = upload()
    assert share("alice", fid, "nobody").status_code == 404
    assert share("alice", fid, "alice").status_code == 400
    assert share("alice", fid, "bob").status_code == 201
    assert share("alice", fid, "bob").status_code == 409


def test_viewer_cannot_reshare(upload, share):
    fid = upload()
    share("alice", fid, "bob")
    assert share("bob", fid, "carol").status_code == 404


def test_non_owner_cannot_read_audit_log(client, users, upload):
    fid = upload()
    assert client.get(f"/audit/{fid}", headers=users["bob"]["headers"]).status_code == 404


# ---------- revocation ----------

def test_revoke_removes_access(client, users, upload, share, download):
    fid = upload()
    share("alice", fid, "bob")
    assert download("bob", fid).status_code == 200

    r = client.delete(f"/share/{fid}/bob", headers=users["alice"]["headers"])
    assert r.status_code == 200
    assert download("bob", fid).status_code == 404
    assert download("alice", fid).status_code == 200  # owner unaffected


def test_non_owner_cannot_revoke_and_owner_cannot_self_revoke(client, users, upload, share):
    fid = upload()
    share("alice", fid, "bob")
    assert client.delete(f"/share/{fid}/alice", headers=users["bob"]["headers"]).status_code == 404
    assert client.delete(f"/share/{fid}/alice", headers=users["alice"]["headers"]).status_code == 400


# ---------- audit trail ----------

def test_audit_trail_records_full_lifecycle(client, users, upload, share, download, audit_actions):
    fid = upload()
    share("alice", fid, "bob")
    download("bob", fid)
    client.delete(f"/share/{fid}/bob", headers=users["alice"]["headers"])
    assert audit_actions(fid) == ["upload", "share:bob", "download", "revoke:bob"]

    # ---------- hardening ----------

def test_delete_removes_ciphertext_and_all_access(appmod, client, users, upload, share, download):
    fid = upload(content=b"delete me")
    share("alice", fid, "bob")
    from models import File
    with appmod.app.app_context():
        path = os.path.join(appmod.STORAGE_DIR, appmod.db.session.get(File, fid).storage_path)
    assert os.path.exists(path)

    assert client.delete(f"/files/{fid}", headers=users["alice"]["headers"]).status_code == 200
    assert not os.path.exists(path)
    assert download("alice", fid).status_code == 404
    assert download("bob", fid).status_code == 404


def test_non_owner_cannot_delete(client, users, upload, share, download):
    fid = upload()
    share("alice", fid, "bob")
    assert client.delete(f"/files/{fid}", headers=users["bob"]["headers"]).status_code == 404
    assert download("alice", fid).status_code == 200


def test_cors_allows_only_listed_origins(client):
    hdrs = {"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"}
    ok = client.options("/login", headers={**hdrs, "Origin": "http://localhost:5173"})
    assert ok.headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"
    bad = client.options("/login", headers={**hdrs, "Origin": "http://evil.example"})
    assert "Access-Control-Allow-Origin" not in bad.headers


def test_login_is_rate_limited(client, monkeypatch):
    monkeypatch.setenv("LOGIN_LIMIT", "3 per minute")
    codes = [
        client.post("/login", json={"username": "alice", "password": "wrong-password"},
                    environ_base={"REMOTE_ADDR": "10.9.9.9"}).status_code
        for _ in range(6)
    ]
    assert codes[:3] == [401, 401, 401]
    assert 429 in codes[3:]