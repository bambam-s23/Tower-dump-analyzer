import io

from openpyxl import load_workbook

from backend.app import extras
from tests.conftest import make_request

CSV = (b"caller,receiver,timestamp,duration,tower_id,latitude,longitude,event_type\n"
       b"9000000001,9000000002,2026-01-01T08:00:00,30,TWR-001,23.3441,85.3096,Outgoing\n"
       b"9000000001,9000000003,2026-01-01T09:30:00,60,TWR-002,23.3560,85.3250,Outgoing\n")


def _case(client, auth, title="Test case"):
    return client.post("/api/cases", json={"title": title, "description": "scope"}, headers=auth).json()["id"]


def _linked_request_with_points(client, auth, cid):
    d = make_request(client, auth, case_id=cid)
    t = d["token"]
    client.post(f"/api/share/{t}/consent", json={"accept": True})
    for lat, lon in [(23.3441, 85.3096), (23.3500, 85.3150), (23.3560, 85.3250)]:
        assert client.post(f"/api/share/{t}/location", json={"latitude": lat, "longitude": lon, "accuracy": 12}).status_code == 200
    return d


def test_request_links_to_case_and_shows_in_history(client, auth):
    cid = _case(client, auth, "Linked case")
    d = _linked_request_with_points(client, auth, cid)
    assert d["case_id"] == cid
    row = next(r for r in client.get("/api/location/requests", headers=auth).json()["requests"] if r["id"] == d["id"])
    assert row["case_title"] == "Linked case"


def test_cannot_link_to_someone_elses_case(client, auth, auth2):
    cid = _case(client, auth, "Mine only")
    r = client.post("/api/location/requests", json={"mobile": "+919876543210", "purpose": "Welfare check", "case_id": cid}, headers=auth2)
    assert r.status_code == 404


def test_case_location_summary_has_gps_towers_notes_timeline(client, auth):
    cid = _case(client, auth, "Summary case")
    _linked_request_with_points(client, auth, cid)
    up = client.post("/api/upload", files=[("files", ("c.csv", CSV, "text/csv"))], data={"case_id": cid}, headers=auth)
    assert up.status_code == 200, up.text
    client.post(f"/api/cases/{cid}/notes", json={"body": "Checked the route"}, headers=auth)
    d = client.get(f"/api/cases/{cid}/location", headers=auth).json()
    assert d["counts"] == {"requests": 1, "points": 3, "towers": 2, "notes": 1}
    kinds = {e["kind"] for e in d["timeline"]}
    assert {"GPS request", "Consent", "GPS point", "Tower", "Note"} <= kinds
    times = [e["time"] for e in d["timeline"]]
    assert len(times) == len(d["timeline"])


def test_location_pdf_and_excel_exports(client, auth):
    cid = _case(client, auth, "Export case")
    _linked_request_with_points(client, auth, cid)
    client.post("/api/upload", files=[("files", ("c.csv", CSV, "text/csv"))], data={"case_id": cid}, headers=auth)
    pdf = client.get(f"/api/cases/{cid}/location-report.pdf", headers=auth)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF") and len(pdf.content) > 2000
    x = client.get(f"/api/cases/{cid}/location-report.xlsx", headers=auth)
    assert x.status_code == 200 and x.content[:2] == b"PK"
    wb = load_workbook(io.BytesIO(x.content))
    assert {"Summary", "GPS points", "Towers", "Timeline", "GPS requests", "Notes"} <= set(wb.sheetnames)
    assert wb["GPS points"].max_row == 4 and wb["Towers"].max_row == 3
    assert wb["GPS points"]["G2"].value.startswith("https://www.google.com/maps")


def test_empty_case_still_exports(client, auth):
    cid = _case(client, auth, "Empty case")
    assert client.get(f"/api/cases/{cid}/location-report.pdf", headers=auth).content.startswith(b"%PDF")
    assert client.get(f"/api/cases/{cid}/location-report.xlsx", headers=auth).content[:2] == b"PK"


def test_exports_respect_case_ownership(client, auth, auth2):
    cid = _case(client, auth, "Private case")
    for path in ("location", "location-report.pdf", "location-report.xlsx"):
        assert client.get(f"/api/cases/{cid}/{path}", headers=auth2).status_code == 404


def test_map_drawing_handles_empty_one_and_many_points():
    assert extras.map_drawing([], []).width == 500
    one = [{"request_id": "a", "latitude": 10.0, "longitude": 20.0}]
    assert extras.map_drawing(one, []).height == 320
    many = [{"request_id": "a", "latitude": 10 + i * 0.001, "longitude": 20 + i * 0.002} for i in range(60)]
    tw = [{"tower_id": "T1", "latitude": 10.01, "longitude": 20.02}]
    assert extras.map_drawing(many, tw) is not None
