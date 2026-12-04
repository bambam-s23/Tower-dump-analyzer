from urllib.parse import quote

from tests.conftest import make_request


def test_local_link_is_flagged_not_public(client, auth):
    d = make_request(client, auth)
    assert d["public"] is False
    assert "run_public.py" in d["link_warning"]
    assert d["qr_svg"] is None


def test_public_link_has_sms_and_qr(client, auth, public_base):
    d = make_request(client, auth)
    assert d["link"].startswith("https://demo.example.com/share/")
    assert d["public"] is True and d["link_warning"] == ""
    assert d["sms_url"].startswith("sms:+919876543210?&body=")
    assert quote(d["link"]) in d["sms_url"]
    assert d["whatsapp_url"].startswith("https://wa.me/919876543210")
    assert d["qr_svg"] and d["qr_svg"].lstrip().startswith("<svg")


def test_link_uses_public_host_header_when_env_empty(client, auth):
    h = dict(auth, host="abc-def.trycloudflare.com")
    r = client.post("/api/location/requests", json={"mobile": "+919876543210", "purpose": "Welfare check"}, headers=h)
    assert r.json()["link"].startswith("https://abc-def.trycloudflare.com/share/")
    assert r.json()["public"] is True


def test_public_base_endpoint(client, auth, public_base):
    d = client.get("/api/location/public-base", headers=auth).json()
    assert d["public"] is True and d["source"] == "env"


def test_validation_and_auth(client, auth):
    assert client.post("/api/location/requests", json={"mobile": "abc", "purpose": "Welfare check"}, headers=auth).status_code == 400
    assert client.post("/api/location/requests", json={"mobile": "+919876543210", "purpose": "x"}, headers=auth).status_code == 400
    assert client.post("/api/location/requests", json={"mobile": "+919876543210", "purpose": "Welfare check"}).status_code == 401


def test_token_is_never_stored_in_plain_text(client, auth):
    import sqlite3
    from backend.app import main
    d = make_request(client, auth)
    con = sqlite3.connect(main.DB_PATH)
    stored = " ".join(str(v) for row in con.execute("SELECT * FROM location_requests") for v in row)
    con.close()
    assert d["token"] not in stored
