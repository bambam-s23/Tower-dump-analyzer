def test_builtin_templates_listed(client, auth):
    d = client.get("/api/location/templates", headers=auth).json()
    assert len(d["builtin"]) >= 5 and d["mine"] == [] or isinstance(d["mine"], list)


def test_save_dedupe_and_delete(client, auth):
    a = client.post("/api/location/templates", json={"text": "Case review visit"}, headers=auth).json()
    b = client.post("/api/location/templates", json={"text": "Case review visit"}, headers=auth).json()
    assert a["id"] == b["id"] and b["duplicate"] is True
    mine = client.get("/api/location/templates", headers=auth).json()["mine"]
    assert [m["text"] for m in mine].count("Case review visit") == 1
    assert client.delete(f"/api/location/templates/{a['id']}", headers=auth).status_code == 200
    assert client.delete(f"/api/location/templates/{a['id']}", headers=auth).status_code == 404


def test_templates_are_private_and_validated(client, auth, auth2):
    t = client.post("/api/location/templates", json={"text": "Private wording here"}, headers=auth).json()
    assert client.delete(f"/api/location/templates/{t['id']}", headers=auth2).status_code == 404
    assert "Private wording here" not in [m["text"] for m in client.get("/api/location/templates", headers=auth2).json()["mine"]]
    assert client.post("/api/location/templates", json={"text": "x"}, headers=auth).status_code == 400
