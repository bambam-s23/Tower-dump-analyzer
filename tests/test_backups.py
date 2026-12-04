import os
import sqlite3
from pathlib import Path


def test_backup_requires_admin(client, auth):
    assert client.post("/api/admin/backups/run", headers=auth).status_code == 403
    assert client.get("/api/admin/backups", headers=auth).status_code == 403


def test_backup_creates_a_valid_database_copy(client, admin):
    r = client.post("/api/admin/backups/run", headers=admin)
    assert r.status_code == 200
    f = Path(os.environ["BACKUP_DIR"]) / r.json()["name"]
    assert f.exists() and f.stat().st_size > 0
    con = sqlite3.connect(f)
    assert con.execute("SELECT COUNT(*) FROM users").fetchone()[0] >= 1
    con.close()
    assert r.json()["name"] in [b["name"] for b in client.get("/api/admin/backups", headers=admin).json()["backups"]]


def test_old_backups_are_pruned(client, admin, monkeypatch):
    import time
    monkeypatch.setenv("BACKUP_KEEP", "2")
    for _ in range(4):
        client.post("/api/admin/backups/run", headers=admin)
        time.sleep(1.1)       # file names carry the second
    assert len(client.get("/api/admin/backups", headers=admin).json()["backups"]) == 2
