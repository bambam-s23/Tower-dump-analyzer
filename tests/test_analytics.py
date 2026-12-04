from conftest import login, upload, CSV_A

def test_common_numbers_across_towers(client):
    h = login(client); upload(client, h)
    r = client.get("/api/analysis/common-numbers?towers=T1,T2", headers=h).json()
    nums = {x["number"]: x for x in r["results"]}
    assert set(nums) == {"9000000001", "9000000004"}
    assert nums["9000000001"]["tower_count"] == 2

def test_common_numbers_time_window(client):
    h = login(client); upload(client, h)
    r = client.get("/api/analysis/common-numbers?towers=T1,T2&end=2026-01-01T10:05:00Z", headers=h).json()
    assert r["count"] == 0

def test_common_numbers_needs_two_towers(client):
    h = login(client)
    assert client.get("/api/analysis/common-numbers?towers=T1", headers=h).status_code == 400

def test_impossible_travel_flags_fast_movement(client):
    h = login(client); upload(client, h)
    r = client.get("/api/analysis/impossible-travel?max_kmh=200", headers=h).json()
    # 9000000001 moves ~85 km in 10 minutes (~500 km/h)
    assert any(x["number"] == "9000000001" and x["speed_kmh"] > 200 for x in r["results"])

def test_impossible_travel_ignores_slow_movement(client):
    h = login(client); upload(client, h)
    r = client.get("/api/analysis/impossible-travel?max_kmh=2000", headers=h).json()
    assert r["count"] == 0

def test_existing_analyses_still_work(client):
    h = login(client); upload(client, h)
    for path in ["overview", "ai", "network", "towers", "relationships", "telecom-intelligence", "relationship-intelligence",
                 "cross-file", "timeline", "replay", "data-quality"]:
        assert client.get(f"/api/analysis/{path}", headers=h).status_code == 200, path
    for ext in ("csv", "xlsx", "pdf"):
        assert client.get(f"/api/reports/export.{ext}", headers=h).status_code == 200, ext


def test_heatmap_health_activity(client):
    h = login(client); upload(client, h)
    hm = client.get("/api/analysis/heatmap", headers=h).json()
    assert hm["total"] == 4 and len(hm["matrix"]) == 7 and len(hm["matrix"][0]) == 24
    hs = client.get("/api/analysis/health-score", headers=h).json()
    assert 0 < hs["score"] <= 100 and len(hs["components"]) == 7
    assert client.get("/api/activity", headers=h).json()["events"]

def test_case_notes_and_report(client):
    from conftest import make_user
    admin = login(client)
    a = make_user(client, admin, "alice"); b = make_user(client, admin, "bobby")
    case = client.post("/api/cases", json={"title": "Case <1>"}, headers=a).json()["id"]
    assert client.post(f"/api/cases/{case}/notes", json={"body": "Tower T1 overlaps T2"}, headers=a).status_code == 200
    assert client.post(f"/api/cases/{case}/notes", json={"body": "  "}, headers=a).status_code == 400
    assert len(client.get(f"/api/cases/{case}/notes", headers=a).json()["notes"]) == 1
    assert client.get(f"/api/cases/{case}/notes", headers=b).status_code == 404
    assert client.get(f"/api/cases/{case}/report.pdf", headers=b).status_code == 404
    r = client.get(f"/api/cases/{case}/report.pdf", headers=a)
    assert r.status_code == 200 and r.content[:4] == b"%PDF"

def test_live_monitor_reads_uploaded_ip_fields_only(client):
    h = login(client)
    data = (b"caller,receiver,timestamp,duration,tower_id,latitude,longitude,event_type,ip_address\n"
            b"9000000001,9000000002,2026-01-01T10:00:00Z,75,T1,23.3,85.3,Outgoing,203.0.113.10\n")
    assert upload(client, h, data, name="ip_session.csv").status_code == 200
    r = client.get("/api/analysis/live-monitor", headers=h)
    assert r.status_code == 200
    body = r.json()
    assert body["total_records"] == 1
    assert body["calls"][0]["duration_seconds"] == "75.0"
    assert body["calls"][0]["ip_address"] == "203.0.113.10"
    assert body["metrics"]["with_ip"] == 1
