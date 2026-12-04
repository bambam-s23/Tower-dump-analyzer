def test_public_health_is_open(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "online"


def test_health_details_need_login(client):
    assert client.get("/api/health/details").status_code == 401


def test_health_details_shape(client, auth, public_base):
    d = client.get("/api/health/details", headers=auth).json()
    assert d["app"] == "ok" and d["database"]["ok"] is True
    assert d["public"]["base"] == "https://demo.example.com" and d["public"]["public"] is True
    assert "backups" in d and "location" in d and d["uptime_s"] >= 0


def test_health_page_served_without_cache(client):
    r = client.get("/health")
    assert r.status_code == 200 and "System health" in r.text
    assert "no-cache" in r.headers["cache-control"]


def test_pages_and_static_are_not_cached(client):
    assert "no-cache" in client.get("/").headers["cache-control"]
    assert "no-cache" in client.get("/static/app.js").headers["cache-control"]
