import os, sys, tempfile, importlib
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

@pytest.fixture()
def client(monkeypatch):
    tmp = tempfile.mkdtemp()
    monkeypatch.setenv("DATABASE_PATH", f"{tmp}/t.db")
    monkeypatch.setenv("UPLOAD_DIR", f"{tmp}/up")
    monkeypatch.setenv("ADMIN_PASSWORD", "Admin-Passw0rd!x")
    monkeypatch.setenv("SECRET_KEY", "x" * 40)
    monkeypatch.setenv("MAX_LOGIN_FAILURES", "3")
    monkeypatch.setenv("ALLOW_REGISTRATION", "false")
    import backend.app.main as m
    m = importlib.reload(m)
    from fastapi.testclient import TestClient
    c = TestClient(m.app)
    c.m = m
    return c

def login(c, user="admin", pw="Admin-Passw0rd!x"):
    r = c.post("/api/auth/login", json={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}

def make_user(c, admin_headers, name, pw="Analyst-Pass123!"):
    r = c.post("/api/admin/users", json={"username": name, "password": pw}, headers=admin_headers)
    assert r.status_code == 200, r.text
    # first sign-in forces a password change
    tok = c.post("/api/auth/login", json={"username": name, "password": pw}).json()
    h = {"Authorization": "Bearer " + tok["token"]}
    assert tok["must_change"] is True
    new = pw + "-new"
    assert c.post("/api/auth/change-password", json={"current_password": pw, "new_password": new}, headers=h).status_code == 200
    return login(c, name, new)

CSV_A = (b"caller,receiver,timestamp,duration,tower_id,latitude,longitude,event_type\n"
         b"9000000001,9000000002,2026-01-01T10:00:00,30,T1,23.30,85.30,Outgoing\n"
         b"9000000001,9000000003,2026-01-01T10:10:00,40,T2,23.90,85.90,Outgoing\n"
         b"9000000004,9000000002,2026-01-01T11:00:00,20,T1,23.30,85.30,Incoming\n"
         b"9000000004,9000000005,2026-01-01T12:00:00,10,T2,23.90,85.90,SMS\n")

def upload(c, headers, data=CSV_A, name="a.csv", case_id=None):
    form = {"case_id": case_id} if case_id else None
    return c.post("/api/upload", files=[("files", (name, data, "text/csv"))], data=form, headers=headers)
