import sqlite3

from backend.app import main
from tests.conftest import make_request


def test_full_consent_flow(client, auth):
    t = make_request(client, auth)["token"]
    assert client.get(f"/api/share/{t}").json()["status"] == "opened"
    # no GPS accepted before consent
    assert client.post(f"/api/share/{t}/location", json={"latitude": 12.9, "longitude": 77.6}).status_code == 403
    assert client.post(f"/api/share/{t}/consent", json={"accept": True}).json()["status"] == "consented"
    assert client.post(f"/api/share/{t}/location", json={"latitude": 12.9, "longitude": 77.6, "accuracy": 18}).json()["stored"] is True
    assert client.post(f"/api/share/{t}/location", json={"latitude": 123, "longitude": 77.6}).status_code == 400
    assert client.post(f"/api/share/{t}/stop").json()["status"] == "stopped"
    assert client.post(f"/api/share/{t}/location", json={"latitude": 12.9, "longitude": 77.6}).status_code == 403
    pts = client.get("/api/location/points", headers=auth).json()["points"]
    assert any(abs(p["latitude"] - 12.9) < 1e-6 for p in pts)


def test_declined_request_stores_nothing(client, auth):
    t = make_request(client, auth)["token"]
    assert client.post(f"/api/share/{t}/consent", json={"accept": False}).json()["status"] == "declined"
    assert client.post(f"/api/share/{t}/location", json={"latitude": 1, "longitude": 1}).status_code == 403


def test_revoke_blocks_further_points(client, auth):
    d = make_request(client, auth)
    t = d["token"]
    client.post(f"/api/share/{t}/consent", json={"accept": True})
    assert client.post(f"/api/location/requests/{d['id']}/revoke", headers=auth).json()["status"] == "revoked"
    assert client.post(f"/api/share/{t}/location", json={"latitude": 1, "longitude": 1}).status_code == 403


def test_expired_link_is_rejected(client, auth):
    d = make_request(client, auth)
    con = sqlite3.connect(main.DB_PATH)
    con.execute("UPDATE location_requests SET expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (d["id"],))
    con.commit()
    con.close()
    assert client.post(f"/api/share/{d['token']}/consent", json={"accept": True}).status_code == 410


def test_unknown_token_is_404(client):
    assert client.get("/api/share/not-a-real-token").status_code == 404


def test_other_users_cannot_see_or_revoke(client, auth, auth2):
    d = make_request(client, auth)
    assert client.post(f"/api/location/requests/{d['id']}/revoke", headers=auth2).status_code == 404
    ids = [r["id"] for r in client.get("/api/location/requests", headers=auth2).json()["requests"]]
    assert d["id"] not in ids
