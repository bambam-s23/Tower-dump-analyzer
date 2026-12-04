from conftest import login, make_user, upload, CSV_A

def test_users_cannot_see_each_others_data(client):
    admin = login(client)
    a = make_user(client, admin, "alice"); b = make_user(client, admin, "bobby")
    assert upload(client, a).status_code == 200
    assert client.get("/api/dashboard", headers=a).json()["metrics"]["records"] == 4
    assert client.get("/api/dashboard", headers=b).json()["metrics"]["records"] == 0
    assert client.get("/api/analysis/search?q=9000000001", headers=b).json()["count"] == 0
    assert client.get("/api/analysis/search?q=9000000001", headers=a).json()["count"] == 2
    assert client.get("/api/datasets", headers=b).json() == {"datasets": []} or not client.get("/api/datasets", headers=b).json().get("datasets")

def test_case_isolation_and_case_filter(client):
    admin = login(client)
    a = make_user(client, admin, "alice"); b = make_user(client, admin, "bobby")
    case = client.post("/api/cases", json={"title": "Case 1"}, headers=a).json()["id"]
    assert client.patch(f"/api/cases/{case}", json={"status": "Closed"}, headers=b).status_code == 404
    assert client.post(f"/api/cases/{case}/evidence", files={"file": ("e.txt", b"x")}, headers=b).status_code == 404
    assert upload(client, b, case_id=case).status_code == 404       # cannot attach data to someone else's case
    assert upload(client, a, case_id=case).status_code == 200
    assert upload(client, a, name="b.csv").status_code == 200       # a second dataset outside the case
    assert client.get("/api/dashboard", headers=a).json()["metrics"]["records"] == 8
    assert client.get(f"/api/dashboard?case_id={case}", headers=a).json()["metrics"]["records"] == 4
    assert client.get(f"/api/analysis/overview?case_id={case}", headers=b).status_code == 404

def test_evidence_integrity_roundtrip(client):
    h = login(client)
    case = client.post("/api/cases", json={"title": "C"}, headers=h).json()["id"]
    ev = client.post(f"/api/cases/{case}/evidence", files={"file": ("e.txt", b"hello")}, headers=h).json()
    assert client.get(f"/api/evidence/{ev['id']}/verify", headers=h).json()["valid"] is True
    open(client.m.UPLOAD_DIR / f"evidence_{ev['id']}_e.txt", "wb").write(b"tampered")
    assert client.get(f"/api/evidence/{ev['id']}/verify", headers=h).json()["valid"] is False

def test_rejected_rows_are_reported_not_dropped_silently(client):
    h = login(client)
    bad = CSV_A + b"9000000009,1,2,3,4,5,6,7,8,9,10,11\n"       # too many fields
    r = upload(client, h, bad).json()["datasets"][0]
    assert r["rows"] == 4 and r["rejected_rows"] == 1

def test_unrecognised_csv_rejected(client):
    h = login(client)
    assert upload(client, h, b"foo,bar\n1,2\n").status_code == 400

def test_search_escapes_wildcards(client):
    h = login(client)
    upload(client, h)
    assert client.get("/api/analysis/search?q=%25", headers=h).json()["count"] == 0
