from conftest import login, make_user, upload
from urllib.parse import urlparse


def _token(link): return urlparse(link).path.rsplit("/", 1)[1]


def test_validate_number(client):
    h = login(client)
    ok = client.get("/api/location/validate", params={"number": "+91 90000-00001"}, headers=h).json()
    assert ok["valid"] and ok["normalized"] == "+919000000001" and "•" in ok["masked"]
    for bad in ["", "abc", "12345", "1111111111", "+91+9000000001", "9" * 20]:
        assert not client.get("/api/location/validate", params={"number": bad}, headers=h).json()["valid"], bad


def test_endpoints_require_login(client):
    assert client.get("/api/location/requests").status_code == 401
    assert client.post("/api/location/requests", json={"mobile": "9000000001", "purpose": "x"}).status_code == 401


def test_full_consent_flow(client):
    h = login(client)
    r = client.post("/api/location/requests", json={"mobile": "9000000001", "purpose": "Welfare check", "expires_minutes": 30}, headers=h)
    assert r.status_code == 200, r.text
    d = r.json(); tok = _token(d["link"])
    assert d["whatsapp_url"].startswith("https://wa.me/9000000001?text=") and "/share/" in d["link"]
    assert "link_warning" in d  # local/dev links must be explained before external sharing
    assert client.get(f"/share/{tok}").status_code == 200                      # consent page served
    assert client.get("/share/not-a-token").status_code == 200                 # page shell only; API validates
    assert client.get("/api/share/not-a-token").status_code == 404
    info = client.get(f"/api/share/{tok}").json()
    assert info["status"] == "opened" and info["requested_by"] == "admin"
    # GPS must be refused before consent
    pt = {"latitude": 23.3, "longitude": 85.3, "accuracy": 12.5}
    assert client.post(f"/api/share/{tok}/location", json=pt).status_code == 403
    assert client.post(f"/api/share/{tok}/consent", json={"accept": True}).json()["status"] == "consented"
    assert client.post(f"/api/share/{tok}/location", json=pt).status_code == 200
    assert client.post(f"/api/share/{tok}/location", json={"latitude": 123, "longitude": 0}).status_code == 400
    pts = client.get("/api/location/points", headers=h).json()
    assert pts["count"] == 1 and pts["points"][0]["accuracy_m"] == 12.5
    assert pts["points"][0]["google_maps_url"].startswith("https://www.google.com/maps?q=23.3,85.3")
    lst = client.get("/api/location/requests", headers=h).json()["requests"]
    assert lst[0]["status"] == "consented" and lst[0]["points"] == 1 and "9000000001" not in str(lst)   # masked
    assert client.post(f"/api/share/{tok}/stop").json()["status"] == "stopped"
    assert client.post(f"/api/share/{tok}/location", json=pt).status_code == 403


def test_decline_blocks_gps(client):
    h = login(client)
    tok = _token(client.post("/api/location/requests", json={"mobile": "9000000002", "purpose": "Check"}, headers=h).json()["link"])
    assert client.post(f"/api/share/{tok}/consent", json={"accept": False}).json()["status"] == "declined"
    assert client.post(f"/api/share/{tok}/location", json={"latitude": 1, "longitude": 1}).status_code == 403
    assert client.post(f"/api/share/{tok}/consent", json={"accept": True}).status_code == 410


def test_expiry_and_revoke(client):
    h = login(client)
    d = client.post("/api/location/requests", json={"mobile": "9000000003", "purpose": "Check"}, headers=h).json()
    tok = _token(d["link"])
    client.post(f"/api/share/{tok}/consent", json={"accept": True})
    with client.m.db() as c:
        c.execute("UPDATE location_requests SET expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (d["id"],))
    assert client.post(f"/api/share/{tok}/location", json={"latitude": 1, "longitude": 1}).status_code == 403
    assert client.get("/api/location/requests", headers=h).json()["requests"][0]["status"] == "expired"
    d2 = client.post("/api/location/requests", json={"mobile": "9000000004", "purpose": "Check"}, headers=h).json()
    assert client.post(f"/api/location/requests/{d2['id']}/revoke", headers=h).json()["status"] == "revoked"
    assert client.post(f"/api/share/{_token(d2['link'])}/consent", json={"accept": True}).status_code == 410


def test_purpose_required_and_expiry_clamped(client):
    h = login(client)
    assert client.post("/api/location/requests", json={"mobile": "9000000001", "purpose": ""}, headers=h).status_code == 400
    d = client.post("/api/location/requests", json={"mobile": "9000000001", "purpose": "abc", "expires_minutes": 99999}, headers=h).json()
    assert d["expires_minutes"] == 1440


def test_requests_isolated_between_analysts(client):
    admin = login(client)
    a = make_user(client, admin, "alice"); b = make_user(client, admin, "bob")
    d = client.post("/api/location/requests", json={"mobile": "9000000001", "purpose": "Check"}, headers=a).json()
    assert len(client.get("/api/location/requests", headers=a).json()["requests"]) == 1
    assert client.get("/api/location/requests", headers=b).json()["requests"] == []
    assert client.post(f"/api/location/requests/{d['id']}/revoke", headers=b).status_code == 404
    assert len(client.get("/api/location/requests", headers=admin).json()["requests"]) == 1


def test_cdr_search(client):
    h = login(client)
    upload(client, h)
    r = client.get("/api/location/cdr-search", params={"number": "+91 9000000001"}, headers=h).json()
    assert r["matches"] == 2 and {t["tower_id"] for t in r["towers"]} == {"T1", "T2"} and r["with_coordinates"] == 2
    assert "approximate" in r["note"].lower()
    assert client.get("/api/location/cdr-search", params={"number": "bad"}, headers=h).status_code == 400
    admin = login(client)
    a = make_user(client, admin, "carol")
    assert client.get("/api/location/cdr-search", params={"number": "9000000001"}, headers=a).json()["matches"] == 0
    assert client.get("/api/audit/verify", headers=admin).json()["valid"] is True
