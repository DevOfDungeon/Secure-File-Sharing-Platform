import io
import os
import sys

import pytest
from dotenv import dotenv_values

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

# Point the app at a separate TEST database BEFORE app.py is imported.
# The URL is derived from your .env, so no credentials are committed to git.
_base = dotenv_values(os.path.join(ROOT, ".env")).get("DATABASE_URL", "")
TEST_URL = os.environ.get("TEST_DATABASE_URL") or _base.rsplit("/", 1)[0] + "/secure_file_sharing_test"
os.environ["DATABASE_URL"] = TEST_URL
os.environ["JWT_SECRET"] = "test-only-secret-" + "x" * 40

os.environ["LOGIN_LIMIT"] = "1000 per minute"
os.environ["REGISTER_LIMIT"] = "1000 per hour"
os.environ["PASSWORD_LIMIT"] = "1000 per minute"

PASSWORDS = {"alice": "alice-password-1", "bob": "bob-password-2", "carol": "carol-password-3"}


@pytest.fixture(scope="session")
def appmod(tmp_path_factory):
    import app as appmod

    uri = appmod.app.config["SQLALCHEMY_DATABASE_URI"]
    assert uri.endswith("_test"), f"refusing to run tests against non-test DB: {uri}"

    appmod.STORAGE_DIR = str(tmp_path_factory.mktemp("storage"))
    appmod.app.config["TESTING"] = True
    with appmod.app.app_context():
        appmod.db.drop_all()
        appmod.db.create_all()
    yield appmod
    with appmod.app.app_context():
        appmod.db.session.remove()
        appmod.db.drop_all()


@pytest.fixture(scope="session")
def client(appmod):
    return appmod.app.test_client()


@pytest.fixture(scope="session")
def users(client):
    """Registers alice/bob/carol once (RSA-4096 keygen is slow) and logs them in."""
    out = {}
    for name, pw in PASSWORDS.items():
        r = client.post("/register", json={"username": name, "password": pw})
        assert r.status_code == 201, r.get_json()
        token = client.post("/login", json={"username": name, "password": pw}).get_json()["token"]
        out[name] = {"password": pw, "headers": {"Authorization": f"Bearer {token}"}}
    return out


@pytest.fixture
def upload(client, users):
    def _upload(owner="alice", content=b"top secret contents", filename="note.txt"):
        r = client.post(
            "/upload",
            headers=users[owner]["headers"],
            data={"file": (io.BytesIO(content), filename)},
            content_type="multipart/form-data",
        )
        assert r.status_code == 201, r.get_json()
        return r.get_json()["file_id"]
    return _upload


@pytest.fixture
def download(client, users):
    def _download(name, file_id, password=None):
        return client.post(
            f"/download/{file_id}",
            headers=users[name]["headers"],
            json={"password": password or users[name]["password"]},
        )
    return _download


@pytest.fixture
def share(client, users):
    def _share(owner, file_id, target, password=None):
        return client.post(
            f"/share/{file_id}",
            headers=users[owner]["headers"],
            json={"username": target, "password": password or users[owner]["password"]},
        )
    return _share


@pytest.fixture
def audit_actions(client, users):
    def _actions(file_id):
        r = client.get(f"/audit/{file_id}", headers=users["alice"]["headers"])
        return [e["action"] for e in r.get_json()["events"]]
    return _actions