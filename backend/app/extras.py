"""v2.7 extras for the Tower Dump Analyzer.

* QR code + SMS link for GPS-sharing requests
* Saved purpose templates
* Case-linked location data (GPS trail, towers, timeline, notes) + PDF / Excel export
* Daily database backups
* Health details + /health page

Installed from main.py with ``install(app, main_module)`` so it can reuse the app's
database, authentication and audit helpers without a circular import.
"""
import io
import math
import os
import sqlite3
import sys
import threading
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlparse

from fastapi import Depends, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

VERSION = "2.8.0"
STARTED = time.time()

DEFAULT_TEMPLATES = [
    "Welfare check - confirming the person is safe",
    "Missing person inquiry - authorized case",
    "Emergency assistance - help is being arranged",
    "Authorized investigation - case reference: ",
    "Meet-up or pickup coordination",
    "Field visit or delivery coordination",
]


# --------------------------------------------------------------------------
# QR + SMS helpers (used by the link-creation endpoint in main.py)
# --------------------------------------------------------------------------
def qr_svg(text: str):
    """Return an inline SVG QR code for ``text`` or None when the 'segno' package is missing."""
    try:
        import segno
        buf = io.BytesIO()
        segno.make(text, error="m").save(buf, kind="svg", scale=5, border=2, xmldecl=False,
                                         dark="#111111", light="#ffffff", nl=False)
        return buf.getvalue().decode("utf-8")
    except Exception:
        return None


def sms_url(number: str, message: str) -> str:
    return f"sms:{number}?&body={quote(message)}"


# --------------------------------------------------------------------------
# Timestamp helpers
# --------------------------------------------------------------------------
def _parse(ts):
    if not ts:
        return None
    try:
        s = str(ts).strip().replace(" ", "T")
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        d = datetime.fromisoformat(s)
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception:
        return None


_MAX_DT = datetime.max.replace(tzinfo=timezone.utc)


def _key(ev):
    return (_parse(ev["time"]) or _MAX_DT, str(ev["time"] or ""))


def _fmt(ts):
    d = _parse(ts)
    return d.strftime("%Y-%m-%d %H:%M:%S UTC") if d else (str(ts) if ts else "")


# --------------------------------------------------------------------------
# Case location data
# --------------------------------------------------------------------------
def case_location_data(c, case):
    cid = case["id"]
    reqs = [dict(r) for r in c.execute(
        "SELECT id,mobile_masked,purpose,owner,status,created_at,expires_at,consent_at,ended_at "
        "FROM location_requests WHERE case_id=? ORDER BY created_at", (cid,)).fetchall()]
    pts = [dict(r) for r in c.execute(
        "SELECT p.id,p.request_id,p.latitude,p.longitude,p.accuracy_m,p.captured_at,r.mobile_masked "
        "FROM location_points p JOIN location_requests r ON r.id=p.request_id "
        "WHERE r.case_id=? ORDER BY p.captured_at, p.id", (cid,)).fetchall()]
    seq = {}
    for p in pts:
        seq[p["request_id"]] = seq.get(p["request_id"], 0) + 1
        p["seq"] = seq[p["request_id"]]
        p["google_maps_url"] = f"https://www.google.com/maps?q={p['latitude']},{p['longitude']}"
    towers = [dict(r) for r in c.execute(
        "SELECT r.tower_id, COUNT(*) AS records, MIN(r.timestamp) AS first_seen, MAX(r.timestamp) AS last_seen, "
        "AVG(r.latitude) AS latitude, AVG(r.longitude) AS longitude "
        "FROM records r JOIN datasets d ON d.id=r.dataset_id "
        "WHERE d.case_id=? AND r.tower_id IS NOT NULL AND r.tower_id<>'' AND r.tower_id<>'<NA>' "
        "GROUP BY r.tower_id ORDER BY records DESC LIMIT 200", (cid,)).fetchall()]
    notes = [dict(r) for r in c.execute(
        "SELECT author,body,created_at FROM case_notes WHERE case_id=? ORDER BY created_at", (cid,)).fetchall()]

    ev = []
    for r in reqs:
        ev.append({"time": r["created_at"], "kind": "GPS request", "detail": f"Link created for {r['mobile_masked']} - {r['purpose']}"})
        if r["consent_at"]:
            ev.append({"time": r["consent_at"], "kind": "Consent", "detail": f"{r['mobile_masked']} agreed to share location"})
        if r["status"] in ("declined", "stopped", "revoked") and r["ended_at"]:
            ev.append({"time": r["ended_at"], "kind": "Ended", "detail": f"{r['mobile_masked']}: {r['status']}"})
    for p in pts:
        acc = "" if p["accuracy_m"] is None else f" +/-{round(p['accuracy_m'])} m"
        ev.append({"time": p["captured_at"], "kind": "GPS point", "detail": f"#{p['seq']} {p['mobile_masked']} at {p['latitude']:.5f}, {p['longitude']:.5f}{acc}"})
    for t in towers:
        if t["first_seen"]:
            ev.append({"time": t["first_seen"], "kind": "Tower", "detail": f"Tower {t['tower_id']} first seen ({t['records']} records)"})
        if t["last_seen"] and t["last_seen"] != t["first_seen"]:
            ev.append({"time": t["last_seen"], "kind": "Tower", "detail": f"Tower {t['tower_id']} last seen"})
    for n in notes:
        ev.append({"time": n["created_at"], "kind": "Note", "detail": f"{n['author']}: {n['body']}"})
    ev.sort(key=_key)
    return {"case": dict(case), "requests": reqs, "points": pts, "towers": towers, "notes": notes, "timeline": ev}


# --------------------------------------------------------------------------
# Map drawing (pure ReportLab - works offline, no map tiles)
# --------------------------------------------------------------------------
def map_drawing(points, towers, width=500, height=320):
    from reportlab.graphics.shapes import Drawing, Rect, Line, String, Circle, Polygon, PolyLine
    from reportlab.lib import colors

    d = Drawing(width, height)
    d.add(Rect(0, 0, width, height, fillColor=colors.HexColor("#f4f6fb"), strokeColor=colors.HexColor("#9aa3c0")))
    tw = [t for t in towers if t.get("latitude") is not None and t.get("longitude") is not None][:25]
    coords = [(p["longitude"], p["latitude"]) for p in points] + [(t["longitude"], t["latitude"]) for t in tw]
    if not coords:
        d.add(String(width / 2, height / 2, "No coordinates to plot yet", textAnchor="middle", fontSize=11, fillColor=colors.grey))
        return d
    lons = [c[0] for c in coords]
    lats = [c[1] for c in coords]
    minx, maxx, miny, maxy = min(lons), max(lons), min(lats), max(lats)
    if maxx - minx < 0.002:
        minx, maxx = minx - 0.001, maxx + 0.001
    if maxy - miny < 0.002:
        miny, maxy = miny - 0.001, maxy + 0.001
    kx = math.cos(math.radians((miny + maxy) / 2)) or 1e-6
    wu, hu = (maxx - minx) * kx, (maxy - miny)
    m = 34
    scale = min((width - 2 * m) / wu, (height - 2 * m - 14) / hu)
    ox = (width - wu * scale) / 2
    oy = 22 + (height - 22 - hu * scale) / 2 - 6

    def proj(lon, lat):
        return ox + (lon - minx) * kx * scale, oy + (lat - miny) * scale

    for i in range(5):  # light grid with coordinate labels
        gx = ox + (wu * scale) * i / 4
        gy = oy + (hu * scale) * i / 4
        d.add(Line(gx, oy, gx, oy + hu * scale, strokeColor=colors.HexColor("#dde1ee"), strokeWidth=.4))
        d.add(Line(ox, gy, ox + wu * scale, gy, strokeColor=colors.HexColor("#dde1ee"), strokeWidth=.4))
        d.add(String(gx, oy - 10, f"{minx + (maxx - minx) * i / 4:.4f}", textAnchor="middle", fontSize=5.5, fillColor=colors.grey))
        d.add(String(ox - 3, gy - 2, f"{miny + (maxy - miny) * i / 4:.4f}", textAnchor="end", fontSize=5.5, fillColor=colors.grey))

    for t in tw:  # towers = orange triangles
        x, y = proj(t["longitude"], t["latitude"])
        d.add(Polygon([x, y + 5, x - 4.5, y - 3, x + 4.5, y - 3], fillColor=colors.HexColor("#f59e0b"), strokeColor=colors.HexColor("#b45309"), strokeWidth=.6))
        if len(tw) <= 20:
            d.add(String(x + 6, y - 2, str(t["tower_id"])[:14], fontSize=5.5, fillColor=colors.HexColor("#92400e")))

    by_req = {}
    for p in points:
        by_req.setdefault(p["request_id"], []).append(p)
    label_all = len(points) <= 25
    for plist in by_req.values():  # movement trail per request, in time order
        xy = [proj(p["longitude"], p["latitude"]) for p in plist]
        if len(xy) > 1:
            flat = [v for pt in xy for v in pt]
            d.add(PolyLine(flat, strokeColor=colors.HexColor("#5b3fd0"), strokeWidth=1.3, strokeDashArray=[4, 2]))
        for i, (x, y) in enumerate(xy):
            first, last = i == 0, i == len(xy) - 1
            fill = colors.HexColor("#16a34a") if first else colors.HexColor("#dc2626") if last else colors.HexColor("#7a68c8")
            d.add(Circle(x, y, 3.6 if (first or last) else 2.4, fillColor=fill, strokeColor=colors.white, strokeWidth=.5))
            if first or last or label_all:
                d.add(String(x + 5, y + 3, ("S" if first else "E" if last else "") + str(i + 1) if (first or last) else str(i + 1), fontSize=6, fillColor=colors.HexColor("#1f2358")))

    ly = height - 12  # legend
    d.add(Circle(10, ly + 2, 3, fillColor=colors.HexColor("#16a34a"), strokeColor=colors.white))
    d.add(String(16, ly, "Start", fontSize=6.5))
    d.add(Circle(48, ly + 2, 3, fillColor=colors.HexColor("#dc2626"), strokeColor=colors.white))
    d.add(String(54, ly, "Latest", fontSize=6.5))
    d.add(Polygon([88, ly + 6, 84, ly - 1, 92, ly - 1], fillColor=colors.HexColor("#f59e0b"), strokeColor=colors.HexColor("#b45309"), strokeWidth=.5))
    d.add(String(96, ly, "Tower (approximate area)", fontSize=6.5))
    d.add(String(width - 6, ly, "Plain coordinate plot - no map background", textAnchor="end", fontSize=6, fillColor=colors.grey))
    return d


def build_location_pdf(data, username, chain_note=""):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    st = getSampleStyleSheet()
    esc = lambda t: str(t if t is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    case = data["case"]
    story = [Paragraph(f"Case location report: {esc(case['title'])}", st["Title"]),
             Paragraph(f"Status: {esc(case['status'])} &nbsp;|&nbsp; Owner: {esc(case['owner'])} &nbsp;|&nbsp; Created: {esc(case['created_at'])}", st["Normal"]),
             Paragraph(esc(case.get("description")), st["Normal"]),
             Paragraph(f"Generated {_fmt(datetime.now(timezone.utc).isoformat())} by {esc(username)}", st["Italic"]), Spacer(1, 10)]

    def table(title, head, rows, widths=None, limit=None):
        story.append(Paragraph(title, st["Heading2"]))
        if not rows:
            story.append(Paragraph("None recorded.", st["Normal"]))
            story.append(Spacer(1, 6))
            return
        shown = rows[:limit] if limit else rows
        data_ = [head] + [[Paragraph(esc(x), st["BodyText"]) for x in r] for r in shown]
        t = Table(data_, repeatRows=1, colWidths=widths)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2b2f8f")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                               ("GRID", (0, 0), (-1, -1), .3, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTSIZE", (0, 0), (-1, -1), 7)]))
        story.append(t)
        if limit and len(rows) > limit:
            story.append(Paragraph(f"Showing the first {limit} of {len(rows)} rows. The Excel export contains all rows.", st["Italic"]))
        story.append(Spacer(1, 8))

    summary = [["GPS requests", len(data["requests"])], ["Consented", sum(1 for r in data["requests"] if r["consent_at"])],
               ["GPS points", len(data["points"])], ["Towers in case data", len(data["towers"])], ["Notes", len(data["notes"])]]
    story.append(Paragraph("Summary", st["Heading2"]))
    t = Table([[Paragraph(f"<b>{esc(a)}</b>", st["BodyText"]), Paragraph(esc(b), st["BodyText"])] for a, b in summary], colWidths=[140, 80])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .3, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 8)]))
    story += [t, Spacer(1, 10), Paragraph("Movement map", st["Heading2"]), map_drawing(data["points"], data["towers"]), Spacer(1, 8)]

    table("GPS requests", ["Created", "Recipient", "Purpose", "Status", "Consent"],
          [[_fmt(r["created_at"]), r["mobile_masked"], r["purpose"], r["status"], _fmt(r["consent_at"])] for r in data["requests"]])
    table("GPS points (movement trail, oldest first)", ["#", "Time", "Recipient", "Latitude", "Longitude", "Accuracy"],
          [[p["seq"], _fmt(p["captured_at"]), p["mobile_masked"], f"{p['latitude']:.6f}", f"{p['longitude']:.6f}",
            "" if p["accuracy_m"] is None else f"+/-{round(p['accuracy_m'])} m"] for p in data["points"]], limit=80)
    table("Towers (approximate coverage areas)", ["Tower", "Records", "First seen", "Last seen", "Latitude", "Longitude"],
          [[t["tower_id"], t["records"], _fmt(t["first_seen"]), _fmt(t["last_seen"]),
            "" if t["latitude"] is None else f"{t['latitude']:.5f}", "" if t["longitude"] is None else f"{t['longitude']:.5f}"] for t in data["towers"]], limit=50)
    table("Timeline", ["Time", "Type", "Detail"], [[_fmt(e["time"]), e["kind"], e["detail"]] for e in data["timeline"]], widths=[110, 60, 320], limit=150)
    table("Analyst notes", ["Author", "Note", "Time"], [[n["author"], n["body"], _fmt(n["created_at"])] for n in data["notes"]])
    story.append(Paragraph("GPS positions exist only because each recipient opened a one-time link, agreed, and allowed browser location. "
                           "Tower positions come from authorized uploaded records and are approximate coverage areas, not exact locations. "
                           "This report is a descriptive summary for authorized review and does not establish wrongdoing." + esc(chain_note), st["Italic"]))
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, title="Case location report").build(story)
    return buf.getvalue()


def build_location_xlsx(data):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill

    wb = Workbook()
    head_fill = PatternFill("solid", fgColor="2B2F8F")

    def sheet(ws, head, rows, widths):
        ws.append(head)
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = head_fill
            cell.alignment = Alignment(vertical="center")
        for r in rows:
            ws.append(r)
        for i, w in enumerate(widths):
            ws.column_dimensions[chr(65 + i)].width = w
        ws.freeze_panes = "A2"

    case = data["case"]
    ws = wb.active
    ws.title = "Summary"
    for k, v in [("Case", case["title"]), ("Status", case["status"]), ("Owner", case["owner"]), ("Created", case["created_at"]),
                 ("Description", case.get("description") or ""), ("GPS requests", len(data["requests"])),
                 ("GPS points", len(data["points"])), ("Towers", len(data["towers"])), ("Notes", len(data["notes"])),
                 ("Disclaimer", "GPS only after recipient consent. Tower positions are approximate coverage areas.")]:
        ws.append([k, v])
    for row in ws.iter_rows(min_col=1, max_col=1):
        row[0].font = Font(bold=True)
    ws.column_dimensions["A"].width = 18
    ws.column_dimensions["B"].width = 90

    ws2 = wb.create_sheet("GPS points")
    sheet(ws2, ["Seq", "Time", "Recipient", "Latitude", "Longitude", "Accuracy (m)", "Google Maps"],
          [[p["seq"], _fmt(p["captured_at"]), p["mobile_masked"], p["latitude"], p["longitude"], p["accuracy_m"], p["google_maps_url"]] for p in data["points"]],
          [6, 24, 18, 12, 12, 14, 60])
    for row in ws2.iter_rows(min_row=2, min_col=7, max_col=7):
        row[0].hyperlink = row[0].value
        row[0].font = Font(color="0563C1", underline="single")
    sheet(wb.create_sheet("Towers"), ["Tower", "Records", "First seen", "Last seen", "Latitude", "Longitude"],
          [[t["tower_id"], t["records"], t["first_seen"], t["last_seen"], t["latitude"], t["longitude"]] for t in data["towers"]], [18, 10, 24, 24, 12, 12])
    sheet(wb.create_sheet("Timeline"), ["Time", "Type", "Detail"],
          [[_fmt(e["time"]), e["kind"], e["detail"]] for e in data["timeline"]], [26, 14, 110])
    sheet(wb.create_sheet("GPS requests"), ["Created", "Recipient", "Purpose", "Status", "Consent", "Ended", "Owner"],
          [[_fmt(r["created_at"]), r["mobile_masked"], r["purpose"], r["status"], _fmt(r["consent_at"]), _fmt(r["ended_at"]), r["owner"]] for r in data["requests"]],
          [24, 18, 50, 12, 24, 24, 14])
    sheet(wb.create_sheet("Notes"), ["Author", "Note", "Time"],
          [[n["author"], n["body"], _fmt(n["created_at"])] for n in data["notes"]], [16, 90, 26])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# --------------------------------------------------------------------------
# Backups
# --------------------------------------------------------------------------
def install(app, m):
    """Register all v2.7 routes on ``app``. ``m`` is the main module."""
    on_vercel = getattr(m, "ON_VERCEL", False)

    # ---------------- purpose templates ----------------
    with m.db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS purpose_templates(id TEXT PRIMARY KEY, owner TEXT, text TEXT, created_at TEXT)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_tpl_owner ON purpose_templates(owner)")

    class TemplateBody(BaseModel):
        text: str

    @app.get("/api/location/templates")
    def tpl_list(user=Depends(m.current_user)):
        with m.db() as c:
            rows = c.execute("SELECT id,text FROM purpose_templates WHERE owner=? ORDER BY created_at", (user["username"],)).fetchall()
        return {"builtin": DEFAULT_TEMPLATES, "mine": [dict(r) for r in rows]}

    @app.post("/api/location/templates")
    def tpl_add(body: TemplateBody, user=Depends(m.current_user)):
        text = (body.text or "").strip()[:200]
        if len(text) < 3:
            raise HTTPException(400, "Template text must be 3+ characters")
        with m.db() as c:
            if c.execute("SELECT COUNT(*) n FROM purpose_templates WHERE owner=?", (user["username"],)).fetchone()["n"] >= 30:
                raise HTTPException(400, "You can save up to 30 templates")
            dup = c.execute("SELECT id FROM purpose_templates WHERE owner=? AND text=?", (user["username"], text)).fetchone()
            if dup:
                return {"id": dup["id"], "text": text, "duplicate": True}
            tid = str(uuid.uuid4())
            c.execute("INSERT INTO purpose_templates VALUES(?,?,?,?)", (tid, user["username"], text, m.now()))
        return {"id": tid, "text": text}

    @app.delete("/api/location/templates/{tid}")
    def tpl_delete(tid: str, user=Depends(m.current_user)):
        with m.db() as c:
            n = c.execute("DELETE FROM purpose_templates WHERE id=? AND owner=?", (tid, user["username"])).rowcount
        if not n:
            raise HTTPException(404, "Template not found")
        return {"deleted": tid}

    # ---------------- case location data / reports ----------------
    @app.get("/api/cases/{case_id}/location")
    def case_location(case_id: str, user=Depends(m.current_user)):
        with m.db() as c:
            data = case_location_data(c, m.get_case(c, case_id, user))
        return {"requests": data["requests"], "points": data["points"][-500:], "towers": data["towers"][:50],
                "timeline": data["timeline"][-300:], "notes": len(data["notes"]),
                "counts": {"requests": len(data["requests"]), "points": len(data["points"]),
                           "towers": len(data["towers"]), "notes": len(data["notes"])}}

    @app.get("/api/cases/{case_id}/location-report.pdf")
    def case_location_pdf(case_id: str, user=Depends(m.current_user)):
        with m.db() as c:
            data = case_location_data(c, m.get_case(c, case_id, user))
        try:
            chain = m.verify_audit_chain()
            note = f" Audit chain valid: {chain['valid']} ({chain['entries']} entries)."
        except Exception:
            note = ""
        pdf = build_location_pdf(data, user["username"], note)
        m.audit(user["username"], "CASE_LOCATION_REPORT_PDF", case_id)
        return StreamingResponse(iter([pdf]), media_type="application/pdf",
                                 headers={"Content-Disposition": f"attachment; filename=case_{case_id[:8]}_location_report.pdf"})

    @app.get("/api/cases/{case_id}/location-report.xlsx")
    def case_location_xlsx(case_id: str, user=Depends(m.current_user)):
        with m.db() as c:
            data = case_location_data(c, m.get_case(c, case_id, user))
        xlsx = build_location_xlsx(data)
        m.audit(user["username"], "CASE_LOCATION_REPORT_XLSX", case_id)
        return StreamingResponse(iter([xlsx]), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                 headers={"Content-Disposition": f"attachment; filename=case_{case_id[:8]}_location_report.xlsx"})

    # ---------------- backups ----------------
    def backup_dir() -> Path:
        p = Path(os.getenv("BACKUP_DIR") or (m.DB_PATH.parent / "backups"))
        if not p.is_absolute():
            p = m.BASE / p
        p.mkdir(parents=True, exist_ok=True)
        return p

    def list_backups():
        d = backup_dir()
        out = []
        for f in sorted(d.glob("tower_dump_*.db"), reverse=True):
            s = f.stat()
            out.append({"name": f.name, "size_mb": round(s.st_size / 1048576, 2),
                        "created": datetime.fromtimestamp(s.st_mtime, timezone.utc).isoformat()})
        return out

    def run_backup():
        d = backup_dir()
        dest = d / f"tower_dump_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db"
        src = sqlite3.connect(m.DB_PATH)
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        keep = max(1, int(os.getenv("BACKUP_KEEP", "14")))
        for old in sorted(d.glob("tower_dump_*.db"), reverse=True)[keep:]:
            try:
                old.unlink()
            except OSError:
                pass
        return {"name": dest.name, "size_mb": round(dest.stat().st_size / 1048576, 2)}

    def backup_loop():
        time.sleep(20)
        while True:
            try:
                today = datetime.now().strftime("%Y%m%d")
                if not any(b["name"].startswith(f"tower_dump_{today}") for b in list_backups()):
                    run_backup()
            except Exception as e:  # never crash the app because of a backup problem
                print("backup failed:", e, file=sys.stderr)
            time.sleep(3600)

    backups_enabled = os.getenv("BACKUP_ENABLED", "false" if on_vercel else "true").lower() in ("1", "true", "yes")
    if backups_enabled:
        threading.Thread(target=backup_loop, daemon=True, name="db-backup").start()

    @app.get("/api/admin/backups")
    def backups_list(user=Depends(m.admin_user)):
        return {"enabled": backups_enabled, "keep": int(os.getenv("BACKUP_KEEP", "14")), "backups": list_backups()}

    @app.post("/api/admin/backups/run")
    def backups_run(user=Depends(m.admin_user)):
        info = run_backup()
        m.audit(user["username"], "DB_BACKUP", info["name"])
        return info

    # ---------------- health ----------------
    reach = {"t": 0.0, "v": None}

    def reachable(base: str):
        if time.time() - reach["t"] < 15 and reach["v"] is not None and reach["v"].get("base") == base:
            return reach["v"]
        t0 = time.time()
        try:
            req = urllib.request.Request(base.rstrip("/") + "/api/health", headers={"User-Agent": "tda-health"})
            with urllib.request.urlopen(req, timeout=6) as r:
                res = {"base": base, "ok": r.status == 200, "ms": int((time.time() - t0) * 1000), "error": ""}
        except Exception as e:
            res = {"base": base, "ok": False, "ms": int((time.time() - t0) * 1000), "error": str(e)[:160]}
        reach.update(t=time.time(), v=res)
        return res

    @app.get("/api/health/details")
    def health_details(request: Request, user=Depends(m.current_user)):
        db_ok, size = True, 0.0
        try:
            with m.db() as c:
                c.execute("SELECT 1").fetchone()
                active = c.execute("SELECT COUNT(*) n FROM location_requests WHERE status IN ('pending','opened','consented')").fetchone()["n"]
            size = round(m.DB_PATH.stat().st_size / 1048576, 2)
        except Exception:
            db_ok, active = False, 0
        base = (m.PUBLIC_BASE_URL or m._auto_public_base(request)).rstrip("/")
        is_public = (not m._is_local_base(base)) and urlparse(base).scheme == "https"
        pub = {"base": base, "public": is_public, "source": "env" if m.PUBLIC_BASE_URL else "auto",
               "reachable": None, "ms": None, "error": ""}
        if is_public:
            r = reachable(base)
            pub.update(reachable=r["ok"], ms=r["ms"], error=r["error"])
        try:
            bl = list_backups()
        except Exception:
            bl = []
        return {"app": "ok", "version": VERSION, "time": m.now(), "uptime_s": int(time.time() - STARTED),
                "database": {"ok": db_ok, "size_mb": size}, "public": pub,
                "backups": {"enabled": backups_enabled, "count": len(bl), "last": bl[0] if bl else None},
                "location": {"active_requests": active}, "python": sys.version.split()[0]}

    @app.get("/health", include_in_schema=False)
    def health_page():
        return FileResponse(str(m.FRONTEND / "health.html"), headers={"Cache-Control": "no-cache, must-revalidate"})

    return {"list_backups": list_backups, "run_backup": run_backup}
