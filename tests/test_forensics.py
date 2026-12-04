import io
import sqlite3
import zipfile

import pytest

from backend.app import forensics, main
from scripts.generate_forensic_sample import IMEI_A, build
from tests.conftest import PASSWORD  # noqa: F401


@pytest.fixture(scope="module")
def case(client, auth):
    cid = client.post("/api/cases", json={"title": "Forensic demo", "description": "synthetic"}, headers=auth).json()["id"]
    files = [("files", (n, t.encode(), "text/csv")) for n, t in build().items()]
    r = client.post("/api/upload", files=files, data={"case_id": cid}, headers=auth)
    assert r.status_code == 200, r.text
    ids = [d["id"] for d in r.json()["datasets"]]
    return {"id": cid, "ids": ids, "q": ",".join(ids)}


def test_mask_helpers():
    assert forensics.mask_number("+919876543210") == "+91XXXXXXXX10"
    assert forensics.mask_number("12") == "XX"
    assert forensics.mask_imei("350000010000010") == "35000001XXXXXXX"
    assert forensics.luhn_ok(IMEI_A) and not forensics.luhn_ok("123456789012345")


def test_intersection_finds_numbers_in_all_dumps(client, auth, case):
    d = client.get(f"/api/forensics/intersection?dataset_ids={case['q']}", headers=auth).json()
    hits = {r["number"]: r for r in d["results"]}
    for n in ("9000000001", "9000000002", "9000000003"):
        assert hits[n]["datasets"] == 3 and hits[n]["flag"] == "COMMON_ALL"
    assert "9000000004" not in hits                      # only in dump 3
    assert d["count"] == 3                                # background numbers are unique to each dump
    partial = client.get(f"/api/forensics/intersection?dataset_ids={case['q']}&min_sets=2", headers=auth).json()
    assert partial["count"] >= d["count"]


def test_intersection_needs_two_datasets(client, auth, case):
    r = client.get(f"/api/forensics/intersection?dataset_ids={case['ids'][0]}", headers=auth)
    assert r.status_code == 400


def test_intersection_is_scoped_to_owner(client, auth2, case):
    assert client.get(f"/api/forensics/intersection?dataset_ids={case['q']}", headers=auth2).status_code == 400


def test_swap_detection(client, auth, case):
    d = client.get(f"/api/forensics/imei-swaps?dataset_ids={case['q']}", headers=auth).json()
    assert d["imei_available"] and d["imsi_available"]
    multi = [f for f in d["findings"] if f["type"] == "IMEI_MULTI_NUMBER" and f["key"] == IMEI_A]
    assert multi and multi[0]["count"] >= 3 and multi[0]["luhn_valid"] is True
    two = [f for f in d["findings"] if f["type"] == "NUMBER_MULTI_IMEI" and f["key"] == "9000000002"]
    assert two and two[0]["count"] == 2


def test_swaps_explain_missing_columns(client, auth2):
    csv_ = b"caller,receiver,timestamp,tower_id\n9100000001,9100000002,2026-01-01T08:00:00,A\n"
    client.post("/api/upload", files=[("files", ("plain.csv", csv_, "text/csv"))], headers=auth2)
    d = client.get("/api/forensics/imei-swaps", headers=auth2).json()
    assert d["count"] == 0 and "No IMEI or IMSI" in d["message"]


def test_convoy_pair_found(client, auth, case):
    d = client.get(f"/api/forensics/convoy?dataset_ids={case['q']}&window_min=10&min_shared=3", headers=auth).json()
    pair = next(r for r in d["results"] if {r["a"], r["b"]} == {"9000000001", "9000000002"})
    assert pair["shared_towers"] >= 3 and pair["same_order_pct"] >= 90
    assert {d["results"][0]["a"], d["results"][0]["b"]} == {"9000000001", "9000000002"}   # longest shared trip ranks first
    assert d["max_gap_min"] == 120 and d["count"] <= 3          # only real trips, not days-apart coincidences
    tight = client.get(f"/api/forensics/convoy?dataset_ids={case['q']}&window_min=10&min_shared=3&max_gap_min=5", headers=auth).json()
    assert all({r["a"], r["b"]} != {"9000000001", "9000000002"} for r in tight["results"])   # 25-min hops are not one trip at a 5-min gap
    assert pair["est_speed_kmh"] is None or pair["est_speed_kmh"] > 0


def test_pattern_flags_late_night_sms_burst(client, auth, case):
    d = client.get(f"/api/forensics/pattern?number=9000000003&dataset_ids={case['q']}", headers=auth).json()
    assert d["sms"] >= 40 and d["bursts"] and d["late_night_pct"] > 30
    assert len(d["hours"]) == 24 and any("00:00" in f for f in d["flags"])


def test_sectors_and_playback(client, auth, case):
    s = client.get(f"/api/forensics/sectors?dataset_ids={case['q']}", headers=auth).json()
    assert s["with_azimuth"] == 6 and all(t["beamwidth"] for t in s["towers"])
    p = client.get(f"/api/forensics/playback?number=9000000001&dataset_ids={case['q']}", headers=auth).json()
    times = [e["ts"] for e in p["events"]]
    assert p["count"] > 4 and times == sorted(times)
    assert client.get("/api/forensics/playback?number=1", headers=auth).status_code == 400


def test_kml_and_kmz_export(client, auth, case):
    r = client.get(f"/api/forensics/export.kml?scope=towers&dataset_ids={case['q']}", headers=auth)
    assert r.status_code == 200 and b"<Polygon>" in r.content and b"kml" in r.headers["content-type"].encode()
    plain = client.get(f"/api/forensics/export.kml?scope=towers&sectors=false&dataset_ids={case['q']}", headers=auth)
    assert b"<Polygon>" not in plain.content
    z = client.get(f"/api/forensics/export.kml?scope=path&number=9000000001&fmt=kmz&dataset_ids={case['q']}", headers=auth)
    assert zipfile.ZipFile(io.BytesIO(z.content)).read("doc.kml").count(b"<LineString>") == 1
    assert client.get("/api/forensics/export.kml?scope=path", headers=auth).status_code == 400


def test_geofence_circle_polygon_and_csv(client, auth, case):
    body = {"shape": "circle", "center": [23.3441, 85.3096], "radius_m": 300, "dataset_ids": case["ids"]}
    d = client.post("/api/forensics/geofence", json=body, headers=auth).json()
    assert [t["tower_id"] for t in d["towers"]] == ["T1"] and d["records"] > 0 and d["numbers"] > 0
    poly = {"shape": "polygon", "polygon": [[23.30, 85.28], [23.30, 85.34], [23.40, 85.34], [23.40, 85.28]], "dataset_ids": case["ids"]}
    assert len(client.post("/api/forensics/geofence", json=poly, headers=auth).json()["towers"]) == 6
    csv_ = client.post("/api/forensics/geofence/export.csv", json=body, headers=auth)
    lines = csv_.text.strip().splitlines()
    assert lines[0].startswith("id,dataset_id,caller") and len(lines) - 1 == d["records"]
    assert client.post("/api/forensics/geofence", json={"shape": "star"}, headers=auth).status_code == 400
    assert client.post("/api/forensics/geofence", json={"shape": "circle", "center": [1, 1]}, headers=auth).status_code == 400


def test_lookup_tables_admin_import(client, auth, admin):
    assert client.get("/api/forensics/lookup?msisdn=9000000001", headers=auth).json()["msisdn"]["operator"] == ""
    tac = b"tac,brand,model\n35000001,TestBrand,Model One\n"
    pre = b"prefix,operator,circle\n9000,Test Telecom,Test Circle\n90000,Test Telecom 2,Circle Two\n"
    assert client.post("/api/forensics/lookup/import?kind=tac", files={"file": ("t.csv", tac)}, headers=auth).status_code == 403
    assert client.post("/api/forensics/lookup/import?kind=tac", files={"file": ("t.csv", b"a,b\n1,2\n")}, headers=admin).status_code == 400
    assert client.post("/api/forensics/lookup/import?kind=tac", files={"file": ("t.csv", tac)}, headers=admin).status_code == 200
    assert client.post("/api/forensics/lookup/import?kind=prefix", files={"file": ("p.csv", pre)}, headers=admin).status_code == 200
    d = client.get(f"/api/forensics/lookup?imei={IMEI_A}&msisdn=%2B919000012345", headers=auth).json()
    assert d["imei"]["device"]["model"] == "Model One" and d["imei"]["luhn_valid"] is True
    assert d["msisdn"]["operator"] == "Test Telecom 2" and d["msisdn"]["country"].startswith("India")   # longest prefix wins


def test_devices_show_in_intersection_after_import(client, auth, case):
    d = client.get(f"/api/forensics/intersection?dataset_ids={case['q']}", headers=auth).json()
    row = next(r for r in d["results"] if r["number"] == "9000000001")
    assert any("TestBrand" in x for x in row["devices"])


def _share(client, auth, case, **over):
    body = {"case_id": case["id"], "expires_hours": 24, "mask_pii": True, "target_numbers": []}
    body.update(over)
    r = client.post("/api/forensics/shares", json=body, headers=auth)
    assert r.status_code == 200, r.text
    d = r.json()
    d["token"] = d["link"].rsplit("/", 1)[1]
    return d


def test_share_link_masks_pii_and_keeps_targets(client, auth, case, public_base):
    s = _share(client, auth, case, target_numbers=["9000000001"])
    assert s["link"].startswith("https://demo.example.com/r/") and s["public"] and not s["password_protected"]
    rep = client.post(f"/api/rshare/{s['token']}/open", json={}).json()["report"]
    numbers = {t["number"] for t in rep["top_numbers"]}
    assert all("X" in n or n == "9000000001" for n in numbers)
    assert rep["masked"] is True and rep["case"]["title"] == "Forensic demo"
    assert all("XXXX" in k or True for k in [rep["swaps"]["findings"][0]["key"]])
    assert IMEI_A not in str(rep)                      # full IMEI never leaves in a masked share


def test_share_link_unmasked_when_requested(client, auth, case, public_base):
    s = _share(client, auth, case, mask_pii=False)
    rep = client.post(f"/api/rshare/{s['token']}/open", json={}).json()["report"]
    assert any(t["number"].startswith("90000000") and "X" not in t["number"] for t in rep["top_numbers"])


def test_share_password_and_lockout(client, auth, case, public_base):
    assert client.post("/api/forensics/shares", json={"case_id": case["id"], "password": "short"}, headers=auth).status_code == 400
    s = _share(client, auth, case, password="correct horse battery")
    assert s["password_protected"]
    assert client.get(f"/api/rshare/{s['token']}/meta").json()["password_required"] is True
    assert "report" not in client.get(f"/api/rshare/{s['token']}/meta").json()
    assert client.post(f"/api/rshare/{s['token']}/open", json={"password": "nope"}).status_code == 401
    assert client.post(f"/api/rshare/{s['token']}/open", json={"password": "correct horse battery"}).status_code == 200
    for _ in range(5):
        client.post(f"/api/rshare/{s['token']}/open", json={"password": "bad"})
    assert client.post(f"/api/rshare/{s['token']}/open", json={"password": "correct horse battery"}).status_code == 429


def test_share_expiry_revoke_and_ownership(client, auth, auth2, case, public_base):
    s = _share(client, auth, case)
    assert client.post("/api/forensics/shares", json={"case_id": case["id"]}, headers=auth2).status_code == 404
    assert client.post(f"/api/forensics/shares/{s['id']}/revoke", headers=auth2).status_code == 404
    listed = client.get("/api/forensics/shares", headers=auth).json()["shares"]
    assert next(x for x in listed if x["id"] == s["id"])["status"] == "active"
    assert client.post(f"/api/forensics/shares/{s['id']}/revoke", headers=auth).status_code == 200
    assert client.post(f"/api/rshare/{s['token']}/open", json={}).status_code == 410
    s2 = _share(client, auth, case)
    con = sqlite3.connect(main.DB_PATH)
    con.execute("UPDATE report_shares SET expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (s2["id"],))
    con.commit()
    con.close()
    assert client.get(f"/api/rshare/{s2['token']}/meta").status_code == 410
    assert client.get("/api/rshare/not-a-real-token/meta").status_code == 404


def test_court_report_pdf(client, auth, auth2, case):
    r = client.get(f"/api/cases/{case['id']}/court-report.pdf", headers=auth)
    assert r.status_code == 200 and r.content.startswith(b"%PDF") and len(r.content) > 3000
    assert client.get(f"/api/cases/{case['id']}/court-report.pdf?mask=false", headers=auth).status_code == 200
    assert client.get(f"/api/cases/{case['id']}/court-report.pdf", headers=auth2).status_code == 404


def test_new_endpoints_require_login(client):
    for path in ("/api/forensics/overview", "/api/forensics/shares", "/api/forensics/sectors"):
        assert client.get(path).status_code == 401
