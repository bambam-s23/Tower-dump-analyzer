from conftest import login, make_user

def test_requires_auth(client):
    assert client.get("/api/dashboard").status_code == 401

def test_registration_disabled_by_default(client):
    r = client.post("/api/auth/register", json={"username": "newuser", "password": "Str0ng-Password!"})
    assert r.status_code == 403

def test_weak_password_rejected(client):
    h = login(client)
    r = client.post("/api/admin/users", json={"username": "bob", "password": "short"}, headers=h)
    assert r.status_code == 400

def test_lockout_after_failures(client):
    for _ in range(3):
        assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    r = client.post("/api/auth/login", json={"username": "admin", "password": "Admin-Passw0rd!x"})
    assert r.status_code == 429

def test_must_change_blocks_api_until_changed(client):
    admin = login(client)
    client.post("/api/admin/users", json={"username": "ann", "password": "Analyst-Pass123!"}, headers=admin)
    tok = client.post("/api/auth/login", json={"username": "ann", "password": "Analyst-Pass123!"}).json()
    h = {"Authorization": "Bearer " + tok["token"]}
    assert client.get("/api/dashboard", headers=h).status_code == 403
    assert client.get("/api/me", headers=h).status_code == 200

def test_deactivated_user_loses_access_immediately(client):
    admin = login(client)
    h = make_user(client, admin, "carl")
    assert client.get("/api/dashboard", headers=h).status_code == 200
    client.patch("/api/admin/users/carl", json={"active": False}, headers=admin)
    assert client.get("/api/dashboard", headers=h).status_code == 401

def test_analyst_cannot_use_admin_endpoints(client):
    admin = login(client)
    h = make_user(client, admin, "dina")
    assert client.get("/api/admin/users", headers=h).status_code == 403
    assert client.get("/api/audit", headers=h).status_code == 403

def test_audit_chain_detects_tampering(client):
    h = login(client)
    assert client.get("/api/audit/verify", headers=h).json()["valid"] is True
    with client.m.db() as c:
        c.execute("UPDATE audit SET detail='forged' WHERE id=(SELECT MIN(id) FROM audit WHERE entry_hash IS NOT NULL)")
    assert client.get("/api/audit/verify", headers=h).json()["valid"] is False
