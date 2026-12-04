"""Shared test setup. Uses a throw-away database; never touches your real data."""
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_tmp = tempfile.mkdtemp(prefix="tda_test_")
os.environ.update(
    DATABASE_PATH=f"{_tmp}/test.db", UPLOAD_DIR=f"{_tmp}/uploads", BACKUP_DIR=f"{_tmp}/backups",
    SECRET_KEY="t" * 48, ALLOW_REGISTRATION="true", BACKUP_ENABLED="false", PUBLIC_BASE_URL="",
)

from fastapi.testclient import TestClient  # noqa: E402
from backend.app import main  # noqa: E402

PASSWORD = "Str0ng!Passw0rd#42"


@pytest.fixture(scope="session")
def client():
    return TestClient(main.app)


def _new_user(client, name, admin=False):
    client.post("/api/auth/register", json={"username": name, "password": PASSWORD})
    tok = client.post("/api/auth/login", json={"username": name, "password": PASSWORD}).json()["token"]
    h = {"Authorization": f"Bearer {tok}"}
    client.post("/api/auth/set-pin", json={"pin": "48213"}, headers=h)
    if admin:
        con = sqlite3.connect(main.DB_PATH)
        con.execute("UPDATE users SET role='admin' WHERE username=?", (name,))
        con.commit()
        con.close()
    return h


@pytest.fixture(scope="session")
def auth(client):
    return _new_user(client, "analyst1")


@pytest.fixture(scope="session")
def auth2(client):
    return _new_user(client, "analyst2")


@pytest.fixture(scope="session")
def admin(client):
    return _new_user(client, "boss1", admin=True)


@pytest.fixture()
def public_base(monkeypatch):
    monkeypatch.setattr(main, "PUBLIC_BASE_URL", "https://demo.example.com")


def make_request(client, auth, **over):
    body = {"mobile": "+919876543210", "purpose": "Welfare check", "expires_minutes": 30}
    body.update(over)
    r = client.post("/api/location/requests", json=body, headers=auth)
    assert r.status_code == 200, r.text
    d = r.json()
    d["token"] = d["link"].rsplit("/", 1)[1]
    return d
