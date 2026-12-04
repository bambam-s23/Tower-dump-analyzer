"""v2.8 forensic suite for the Tower Dump Analyzer.

Descriptive analysis of authorized, uploaded tower-dump / CDR files:

* Multi-tower intersection (numbers present in several dumps)
* IMEI / IMSI swap detection
* Co-traveler (convoy) detection
* Timeline and call-pattern analysis (voice vs SMS, durations, late-night, bursts)
* Cell-sector (azimuth wedge) data, movement playback data, geofence filtering
* KML / KMZ export
* Offline IMEI-TAC and MSISDN-prefix lookup tables (imported by the administrator)
* Password-protected, expiring, PII-masked report share links
* Court-ready PDF report

Everything here is a *lead generator*: presence on a tower is not proof of location or involvement.
Installed from main.py with ``install(app, main_module)`` (same pattern as extras.py).
"""
import csv
import hashlib
import hmac
import io
import json
import math
import re
import secrets
import uuid
import zipfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from xml.sax.saxutils import escape as xesc

import numpy as np
import pandas as pd
from fastapi import Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel

REF_DIR = Path(__file__).resolve().parent / "reference"
NA_TEXT = {"", "nan", "none", "<na>", "null", "nat"}

# Optional columns are read from the original CSV row (records.raw_json), so no schema change is needed.
FIELD_ALIASES = {
    "imei": ["imei", "imei_number", "device_imei", "a_imei", "calling_imei", "handset_imei"],
    "imsi": ["imsi", "imsi_number", "a_imsi", "calling_imsi"],
    "azimuth": ["azimuth", "azimuth_deg", "antenna_azimuth", "sector_azimuth", "bearing", "cell_azimuth", "antenna_direction", "dir"],
    "beamwidth": ["beamwidth", "beam_width", "horizontal_beamwidth", "hbw", "sector_width", "beam"],
    "operator": ["operator", "carrier", "network", "provider", "service_provider"],
    "circle": ["circle", "telecom_circle", "lsa", "region"],
}


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def _norm_key(k):
    return re.sub(r"[^a-z0-9]+", "_", str(k).strip().lower()).strip("_")


def _clean(v):
    if v is None:
        return None
    s = str(v).strip()
    return None if s.lower() in NA_TEXT else s


def _digits(v):
    s = _clean(v)
    if s is None:
        return None
    s = re.sub(r"\.0+$", "", s)
    d = re.sub(r"\D", "", s)
    return d or None


def _tail(n):
    return re.sub(r"\D", "", str(n or ""))[-10:]


def mask_number(n):
    """Hide the middle digits (keep first 2 and last 2) - used for bystander privacy."""
    s = str(n or "")
    pos = [i for i, ch in enumerate(s) if ch.isdigit()]
    if len(pos) <= 4:
        return "X" * len(s)
    hide = set(pos[2:len(pos) - 2])
    return "".join("X" if i in hide else ch for i, ch in enumerate(s))


def mask_imei(s):
    d = _digits(s)
    if not d:
        return s
    return d[:8] + "X" * max(0, len(d) - 8)          # the first 8 digits (TAC) identify the model, not the person


def luhn_ok(d):
    if not d or not d.isdigit() or len(d) != 15:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def haversine_km(lat1, lon1, lat2, lon2):
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def dest_point(lat, lon, bearing, km):
    r = 6371.0088
    d, b = km / r, math.radians(bearing)
    p1, l1 = math.radians(lat), math.radians(lon)
    p2 = math.asin(math.sin(p1) * math.cos(d) + math.cos(p1) * math.sin(d) * math.cos(b))
    l2 = l1 + math.atan2(math.sin(b) * math.sin(d) * math.cos(p1), math.cos(d) - math.sin(p1) * math.sin(p2))
    return math.degrees(p2), (math.degrees(l2) + 540) % 360 - 180


def wedge_polygon(lat, lon, azimuth, beamwidth, km, steps=14):
    pts = [(lat, lon)]
    start = azimuth - beamwidth / 2
    for i in range(steps + 1):
        pts.append(dest_point(lat, lon, start + beamwidth * i / steps, km))
    pts.append((lat, lon))
    return pts


def point_in_polygon(lat, lon, poly):
    """Ray casting; poly is [[lat, lon], ...]."""
    inside = False
    n = len(poly)
    j = n - 1
    for i in range(n):
        yi, xi = poly[i][0], poly[i][1]
        yj, xj = poly[j][0], poly[j][1]
        if ((yi > lat) != (yj > lat)) and (lon < (xj - xi) * (lat - yi) / ((yj - yi) or 1e-12) + xi):
            inside = not inside
        j = i
    return inside


def event_kind(e):
    s = str(e or "").lower()
    if any(k in s for k in ("sms", "text", "msg", "message")):
        return "sms"
    if any(k in s for k in ("call", "voice", "mo", "mt", "incoming", "outgoing", "moc", "mtc", "out", "in")):
        return "voice"
    return "other"


# --------------------------------------------------------------------------
# Offline lookup tables (TAC -> device, MSISDN prefix -> operator / circle)
# --------------------------------------------------------------------------
class RefTables:
    def __init__(self, user_dir: Path):
        self.user_dir = user_dir
        self._cache = {}

    def _rows(self, name):
        files = [REF_DIR / name, self.user_dir / name]            # imported table overrides the shipped one
        sig = tuple((f.stat().st_mtime_ns if f.exists() else 0) for f in files)
        hit = self._cache.get(name)
        if hit and hit[0] == sig:
            return hit[1]
        table = {}
        for f in files:
            if not f.exists():
                continue
            with f.open(encoding="utf-8-sig", newline="") as fh:
                lines = [ln for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
            for row in csv.DictReader(lines):
                key = re.sub(r"\D", "", (row.get("tac") or row.get("prefix") or ""))
                if key:
                    table[key] = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
        self._cache[name] = (sig, table)
        return table

    def size(self):
        return {"tac": len(self._rows("tac.csv")), "prefix": len(self._rows("msisdn_prefix.csv"))}

    def device(self, imei):
        d = _digits(imei)
        if not d or len(d) < 8:
            return None
        row = self._rows("tac.csv").get(d[:8])
        return {"tac": d[:8], "brand": row.get("brand", ""), "model": row.get("model", "")} if row else None

    @staticmethod
    def national(msisdn):
        d = re.sub(r"\D", "", str(msisdn or ""))
        if len(d) == 12 and d.startswith("91"):
            return "IN", d[2:]
        if len(d) == 11 and d.startswith("0"):
            return "IN", d[1:]
        if len(d) == 10 and d[0] in "6789":
            return "IN", d
        return None, d

    def operator(self, msisdn):
        country, nat = self.national(msisdn)
        out = {"country": "India (+91)" if country == "IN" else "", "operator": "", "circle": ""}
        table = self._rows("msisdn_prefix.csv")
        for ln in range(min(len(nat), 6), 1, -1):                   # longest prefix wins
            row = table.get(nat[:ln])
            if row:
                out["operator"], out["circle"] = row.get("operator", ""), row.get("circle", "")
                break
        return out


# --------------------------------------------------------------------------
# Data loading
# --------------------------------------------------------------------------
def enrich(df):
    """Add imei/imsi/azimuth/beamwidth/operator/circle/ts columns from the original CSV row."""
    out = df.copy()
    cols = {k: [] for k in FIELD_ALIASES}
    for raw in out["raw_json"].tolist():
        try:
            d = json.loads(raw) if raw else {}
        except Exception:
            d = {}
        nk = {_norm_key(k): v for k, v in d.items()}
        for field, aliases in FIELD_ALIASES.items():
            val = None
            for a in aliases:
                if a in nk and _clean(nk[a]) is not None:
                    val = _clean(nk[a])
                    break
            cols[field].append(val)
    for field, vals in cols.items():
        out[field] = vals
    out["imei"] = out["imei"].map(_digits)
    out["imsi"] = out["imsi"].map(_digits)
    out["azimuth"] = pd.to_numeric(out["azimuth"], errors="coerce")
    out["beamwidth"] = pd.to_numeric(out["beamwidth"], errors="coerce")
    out["ts"] = pd.to_datetime(out["timestamp"], errors="coerce", utc=True)
    return out


def long_frame(df, party="either"):
    if party not in ("caller", "receiver", "either"):
        raise HTTPException(400, "party must be caller, receiver or either")
    base = ["id", "dataset_id", "ts", "tower_id", "latitude", "longitude", "duration", "event_type", "imei", "imsi", "azimuth", "beamwidth"]
    parts = []
    for side in (["caller", "receiver"] if party == "either" else [party]):
        p = df[base + [side]].rename(columns={side: "number"}).copy()
        p["side"] = side
        if side == "receiver":
            p["imei"], p["imsi"] = None, None                       # the handset/SIM belongs to the calling side only
        parts.append(p)
    out = pd.concat(parts, ignore_index=True)
    out["number"] = out["number"].astype(str).str.strip()
    out = out[~out["number"].str.lower().isin(NA_TEXT)]
    out["tower_id"] = out["tower_id"].map(lambda x: None if _clean(x) is None else str(x))
    return out


def _iso(ts):
    return None if ts is None or pd.isna(ts) else ts.isoformat()


# --------------------------------------------------------------------------
# Analyses (pure functions on DataFrames, so they are easy to test)
# --------------------------------------------------------------------------
def analyze_intersection(df, names, ref, party="caller", min_sets=0, limit=500):
    ids = list(names)
    L = long_frame(df[df["dataset_id"].isin(ids)], party)
    need = min_sets if min_sets and min_sets >= 2 else len(ids)
    need = min(need, len(ids))
    rows = []
    for number, g in L.groupby("number"):
        sets = sorted(g["dataset_id"].unique())
        if len(sets) < need:
            continue
        imeis = sorted({x for x in g["imei"].dropna().unique()})
        dev = [ref.device(i) for i in imeis[:3]]
        op = ref.operator(number)
        rows.append({
            "number": number, "datasets": len(sets), "dataset_names": [names[s] for s in sets],
            "records": int(len(g)), "towers": int(g["tower_id"].nunique()),
            "first_seen": _iso(g["ts"].min()), "last_seen": _iso(g["ts"].max()),
            "imeis": imeis[:5], "devices": [f"{d['brand']} {d['model']}".strip() for d in dev if d],
            "operator": op["operator"], "circle": op["circle"], "country": op["country"],
            "flag": "COMMON_ALL" if len(sets) == len(ids) else "COMMON_PARTIAL",
        })
    rows.sort(key=lambda r: (-r["datasets"], -r["records"]))
    return {"selected": len(ids), "required": need, "count": len(rows), "results": rows[:limit]}


def analyze_swaps(df, ref):
    d = df[df["caller"].notna()].copy()
    d["caller"] = d["caller"].astype(str)
    has_imei, has_imsi = bool(d["imei"].notna().any()), bool(d["imsi"].notna().any())
    findings = []

    def sev(n):
        return "high" if n >= 4 else "medium" if n == 3 else "low"

    def build(kind, key_col, rel_col, title):
        sub = d[d[key_col].notna() & d[rel_col].notna()]
        for key, g in sub.groupby(key_col):
            rel = g.groupby(rel_col)["ts"].agg(["min", "max", "count"]).sort_values("min")
            if len(rel) < 2:
                continue
            item = {"type": kind, "title": title, "key": key, "severity": sev(len(rel)), "count": int(len(rel)),
                    "records": int(len(g)), "first_seen": _iso(g["ts"].min()), "last_seen": _iso(g["ts"].max()),
                    "related": [{"value": v, "first_seen": _iso(r["min"]), "last_seen": _iso(r["max"]), "records": int(r["count"])} for v, r in rel.iterrows()]}
            if key_col == "imei":
                dev = ref.device(key)
                item["device"] = f"{dev['brand']} {dev['model']}".strip() if dev else ""
                item["luhn_valid"] = luhn_ok(key)
            findings.append(item)

    if has_imei:
        build("IMEI_MULTI_NUMBER", "imei", "caller", "One handset (IMEI) used with several numbers")
        build("NUMBER_MULTI_IMEI", "caller", "imei", "One number used in several handsets (IMEIs)")
    if has_imsi:
        build("IMSI_MULTI_NUMBER", "imsi", "caller", "One SIM (IMSI) seen with several numbers")
        build("NUMBER_MULTI_IMSI", "caller", "imsi", "One number seen with several SIMs (IMSIs)")
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (order[f["severity"]], -f["count"], -f["records"]))
    msg = "" if (has_imei or has_imsi) else ("No IMEI or IMSI column was found in the uploaded files. Accepted column names: "
                                             + ", ".join(FIELD_ALIASES["imei"][:4] + FIELD_ALIASES["imsi"][:3]) + ".")
    return {"imei_available": has_imei, "imsi_available": has_imsi, "count": len(findings), "findings": findings[:500], "message": msg}


def analyze_convoy(df, window_min=10, min_shared=3, party="either", limit=100, targets=None, max_gap_min=120):
    L = long_frame(df, party)
    L = L.dropna(subset=["ts", "tower_id"]).copy()
    if L.empty:
        return {"count": 0, "results": [], "notes": ["No records with both a timestamp and a tower."]}
    win = max(1, int(window_min)) * 60
    L["t"] = L["ts"].map(lambda x: x.timestamp())
    L["bucket"] = (L["t"] // win).astype(np.int64)
    tgt = {_tail(x) for x in (targets or []) if _tail(x)}
    visits = L[["number", "tower_id", "bucket"]].drop_duplicates().groupby("number").size().to_dict()
    coords = L.dropna(subset=["latitude", "longitude"]).groupby("tower_id")[["latitude", "longitude"]].mean().to_dict("index")
    pairs = defaultdict(list)
    notes = []
    for tower, g in L.groupby("tower_id"):
        g = g.sort_values("t")
        if len(g) > 5000:
            g = g.iloc[:5000]
            notes.append(f"Tower {tower}: only the first 5000 events were compared.")
        nums, ts = g["number"].to_numpy(), g["t"].to_numpy()
        n = len(g)
        for i in range(n):
            k, seen = i + 1, 0
            while k < n and ts[k] - ts[i] <= win and seen < 200:
                if nums[k] != nums[i]:
                    a, b = (nums[i], nums[k]) if nums[i] < nums[k] else (nums[k], nums[i])
                    ta, tb = (ts[i], ts[k]) if nums[i] == a else (ts[k], ts[i])
                    pairs[(a, b)].append((tower, float(ta), float(tb)))
                k += 1
                seen += 1
    results = []
    for (a, b), ev in pairs.items():
        if tgt and not ({_tail(a), _tail(b)} & tgt):
            continue
        stops = {}
        for tower, ta, tb in ev:
            stops.setdefault((tower, int(min(ta, tb) // win)), (tower, ta, tb))
        ordered_all = sorted(stops.values(), key=lambda s: s[1])
        # A convoy is ONE continuous trip: split wherever two meetings are further apart than max_gap_min,
        # then judge the pair by its best trip (most distinct towers). This removes coincidences spread over days.
        gap = max(1, int(max_gap_min)) * 60
        chains, cur = [], [ordered_all[0]]
        for x, y in zip(ordered_all, ordered_all[1:]):
            if y[1] - x[1] > gap:
                chains.append(cur); cur = []
            cur.append(y)
        chains.append(cur)
        seq = max(chains, key=lambda c: (len({s[0] for s in c}), len(c)))
        shared_towers = {s[0] for s in seq}
        if len(shared_towers) < min_shared:
            continue
        ordered = sum(1 for x, y in zip(seq, seq[1:]) if y[2] >= x[2]) / max(1, len(seq) - 1)
        speeds = []
        for x, y in zip(seq, seq[1:]):
            c1, c2 = coords.get(x[0]), coords.get(y[0])
            dt = (y[1] - x[1]) / 3600
            if c1 and c2 and x[0] != y[0] and dt > 0:
                speeds.append(haversine_km(c1["latitude"], c1["longitude"], c2["latitude"], c2["longitude"]) / dt)
        score = len(seq) / max(1, min(visits.get(a, 1), visits.get(b, 1)))
        results.append({"a": a, "b": b, "shared_stops": len(seq), "shared_towers": len(shared_towers), "tower_ids": sorted(shared_towers)[:12],
                        "match_pct": round(min(1.0, score) * 100, 1), "same_order_pct": round(ordered * 100, 1),
                        "est_speed_kmh": round(float(np.median(speeds)), 1) if speeds else None,
                        "first": datetime.fromtimestamp(seq[0][1], timezone.utc).isoformat(),
                        "last": datetime.fromtimestamp(seq[-1][1], timezone.utc).isoformat()})
    results.sort(key=lambda r: (-r["shared_towers"], -r["shared_stops"], -r["match_pct"]))   # longest shared trip first
    notes.append("Two numbers on the same towers close in time can be coincidence (shared commute, same office). Treat as leads.")
    return {"window_min": window_min, "min_shared": min_shared, "max_gap_min": max_gap_min, "count": len(results), "results": results[:limit], "notes": notes[:6]}


def analyze_pattern(df, number="", party="either"):
    L = long_frame(df, party)
    if number:
        tail = _tail(number)
        L = L[L["number"].map(_tail) == tail]
    L = L.dropna(subset=["ts"]).copy()
    out = {"number": number, "total": int(len(L))}
    if L.empty:
        return {**out, "hours": [], "voice": 0, "sms": 0, "other": 0, "flags": [], "bursts": [], "durations": {}}
    L["hour"] = L["ts"].dt.hour
    L["kind"] = L["event_type"].map(event_kind)
    grid = {k: [int(((L["hour"] == h) & (L["kind"] == k)).sum()) for h in range(24)] for k in ("voice", "sms", "other")}
    voice, sms, other = (sum(grid[k]) for k in ("voice", "sms", "other"))
    dur = pd.to_numeric(L.loc[L["kind"] == "voice", "duration"], errors="coerce").dropna()
    buckets = {"under_30s": int((dur < 30).sum()), "30s_to_2m": int(((dur >= 30) & (dur < 120)).sum()),
               "2m_to_10m": int(((dur >= 120) & (dur < 600)).sum()), "over_10m": int((dur >= 600).sum())}
    totals = [grid["voice"][h] + grid["sms"][h] + grid["other"][h] for h in range(24)]
    late = sum(totals[0:6]) / max(1, sum(totals))
    peak = sorted(range(24), key=lambda h: -totals[h])[:3]
    per15 = L.groupby(L["ts"].dt.floor("15min")).size()
    bursts = []
    if len(L) >= 12:
        idx = pd.date_range(per15.index.min(), per15.index.max(), freq="15min")
        if len(idx) <= 20000:                                       # include the quiet stretches, so a burst stands out
            per15 = per15.reindex(idx, fill_value=0)
        thr = max(8.0, float(per15.mean() + 3 * per15.std(ddof=0)))
        bursts = [{"start": _iso(t), "events": int(c)} for t, c in per15[per15 >= thr].sort_values(ascending=False).head(5).items()]
    flags = []
    if late >= 0.35 and sum(totals) >= 10:
        flags.append(f"{round(late * 100)}% of activity is between 00:00 and 05:59")
    if bursts:
        flags.append(f"{len(bursts)} burst window(s) of unusually high activity")
    if sms and voice and sms / voice >= 4:
        flags.append("SMS-heavy pattern (at least 4 SMS for each call)")
    return {**out, "hours": totals, "grid": grid, "voice": voice, "sms": sms, "other": other,
            "sms_to_voice": round(sms / voice, 2) if voice else None, "late_night_pct": round(late * 100, 1),
            "peak_hours": peak, "durations": {"calls": int(len(dur)), "total_s": int(dur.sum()) if len(dur) else 0,
                                              "avg_s": round(float(dur.mean()), 1) if len(dur) else 0, "max_s": int(dur.max()) if len(dur) else 0, "buckets": buckets},
            "flags": flags, "bursts": bursts, "first": _iso(L["ts"].min()), "last": _iso(L["ts"].max())}


def tower_table(df):
    d = df.dropna(subset=["tower_id"])
    d = d[~d["tower_id"].astype(str).str.lower().isin(NA_TEXT)]
    out = []
    for tid, g in d.groupby("tower_id"):
        lat, lon = g["latitude"].mean(), g["longitude"].mean()
        az = sorted({round(float(x), 1) for x in g["azimuth"].dropna().unique()})
        bw = g["beamwidth"].dropna()
        out.append({"tower_id": str(tid), "records": int(len(g)), "latitude": None if pd.isna(lat) else float(lat),
                    "longitude": None if pd.isna(lon) else float(lon), "azimuth": az[0] if az else None, "azimuths": az[:6],
                    "beamwidth": float(bw.iloc[0]) if len(bw) else None,
                    "first_seen": _iso(g["ts"].min()), "last_seen": _iso(g["ts"].max())})
    out.sort(key=lambda t: -t["records"])
    return out


def playback_events(df, number, party="either", start="", end="", cap=5000):
    L = long_frame(df, party)
    L = L[L["number"].map(_tail) == _tail(number)].dropna(subset=["ts"]).sort_values("ts")
    if start:
        t = pd.to_datetime(start, errors="coerce", utc=True)
        L = L[L["ts"] >= t] if not pd.isna(t) else L
    if end:
        t = pd.to_datetime(end, errors="coerce", utc=True)
        L = L[L["ts"] <= t] if not pd.isna(t) else L
    no_coord = int(L["latitude"].isna().sum())
    L = L.dropna(subset=["latitude", "longitude"])
    ev = [{"ts": _iso(r.ts), "tower_id": r.tower_id, "latitude": float(r.latitude), "longitude": float(r.longitude),
           "event_type": r.event_type, "azimuth": None if pd.isna(r.azimuth) else float(r.azimuth)} for r in L.head(cap).itertuples()]
    return {"number": number, "count": len(ev), "events": ev, "skipped_without_coordinates": no_coord, "truncated": len(L) > cap}


def build_kml(name, towers, sector_km=1.5, default_bw=65, path=None, path_name="Path"):
    k = ['<?xml version="1.0" encoding="UTF-8"?>', '<kml xmlns="http://www.opengis.net/kml/2.2"><Document>',
         f"<name>{xesc(name)}</name>",
         '<Style id="tw"><IconStyle><scale>1.0</scale></IconStyle></Style>',
         '<Style id="sec"><LineStyle><color>ff0090ff</color><width>1.5</width></LineStyle><PolyStyle><color>5500b4ff</color></PolyStyle></Style>',
         '<Style id="pth"><LineStyle><color>ffd0803f</color><width>3</width></LineStyle></Style>']
    if towers:
        k.append("<Folder><name>Towers</name>")
        for t in towers:
            if t.get("latitude") is None:
                continue
            desc = f"Records: {t['records']}  First seen: {t.get('first_seen') or ''}  Last seen: {t.get('last_seen') or ''}"
            k.append(f"<Placemark><name>{xesc(str(t['tower_id']))}</name><description>{xesc(desc)}</description><styleUrl>#tw</styleUrl>"
                     f"<Point><coordinates>{t['longitude']:.6f},{t['latitude']:.6f},0</coordinates></Point></Placemark>")
            if t.get("azimuth") is not None:
                poly = wedge_polygon(t["latitude"], t["longitude"], t["azimuth"], t.get("beamwidth") or default_bw, sector_km)
                ring = " ".join(f"{lo:.6f},{la:.6f},0" for la, lo in poly)
                k.append(f"<Placemark><name>{xesc(str(t['tower_id']))} sector</name><styleUrl>#sec</styleUrl>"
                         f"<Polygon><outerBoundaryIs><LinearRing><coordinates>{ring}</coordinates></LinearRing></outerBoundaryIs></Polygon></Placemark>")
        k.append("</Folder>")
    if path:
        k.append(f"<Folder><name>{xesc(path_name)}</name>")
        coords = " ".join(f"{e['longitude']:.6f},{e['latitude']:.6f},0" for e in path)
        k.append(f"<Placemark><name>{xesc(path_name)} route</name><styleUrl>#pth</styleUrl><LineString><tessellate>1</tessellate><coordinates>{coords}</coordinates></LineString></Placemark>")
        for i, e in enumerate(path, 1):
            k.append(f"<Placemark><name>#{i} {xesc(str(e['tower_id']))}</name><TimeStamp><when>{xesc(e['ts'])}</when></TimeStamp>"
                     f"<Point><coordinates>{e['longitude']:.6f},{e['latitude']:.6f},0</coordinates></Point></Placemark>")
        k.append("</Folder>")
    k.append("</Document></kml>")
    return "\n".join(k)


def kml_response(kml, base, fmt):
    if fmt == "kmz":
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("doc.kml", kml)
        return Response(buf.getvalue(), media_type="application/vnd.google-earth.kmz", headers={"Content-Disposition": f'attachment; filename="{base}.kmz"'})
    return Response(kml.encode("utf-8"), media_type="application/vnd.google-earth.kml+xml", headers={"Content-Disposition": f'attachment; filename="{base}.kml"'})


class GeoBody(BaseModel):
    shape: str
    center: Optional[list[float]] = None
    radius_m: Optional[float] = None
    polygon: Optional[list[list[float]]] = None
    dataset_ids: Optional[list[str]] = None


def geofence_filter(df, body):
    towers = tower_table(df)
    inside = set()
    if body.shape == "circle":
        if not body.center or len(body.center) != 2 or not body.radius_m or body.radius_m <= 0:
            raise HTTPException(400, "A circle needs a centre [lat, lon] and a radius in metres")
        if body.radius_m > 500000:
            raise HTTPException(400, "Radius is too large (max 500 km)")
        for t in towers:
            if t["latitude"] is not None and haversine_km(body.center[0], body.center[1], t["latitude"], t["longitude"]) * 1000 <= body.radius_m:
                inside.add(t["tower_id"])
    elif body.shape == "polygon":
        if not body.polygon or len(body.polygon) < 3 or any(len(p) != 2 for p in body.polygon):
            raise HTTPException(400, "A polygon needs at least 3 points [lat, lon]")
        for t in towers:
            if t["latitude"] is not None and point_in_polygon(t["latitude"], t["longitude"], body.polygon):
                inside.add(t["tower_id"])
    else:
        raise HTTPException(400, "shape must be circle or polygon")
    rec = df[df["tower_id"].astype(str).isin(inside)]
    return [t for t in towers if t["tower_id"] in inside], rec


# --------------------------------------------------------------------------
# Case findings (shared by the PDF report and the protected share links)
# --------------------------------------------------------------------------
def _mask_finding(x, fn_num, fn_imei, keep):
    """Mask one swap finding: the key and related values are numbers, IMEIs or IMSIs depending on its type."""
    t = x["type"]
    num = lambda v: v if _tail(v) in keep else fn_num(v)
    imsi = lambda v: "X" * len(str(v))
    key_fn, rel_fn = {"IMEI_MULTI_NUMBER": (fn_imei, num), "NUMBER_MULTI_IMEI": (num, fn_imei),
                      "IMSI_MULTI_NUMBER": (imsi, num), "NUMBER_MULTI_IMSI": (num, imsi)}[t]
    out = dict(x)
    out["key"] = key_fn(x["key"])
    out["related"] = [{**r, "value": rel_fn(r["value"])} for r in x["related"]]
    return out


def _mask_any(obj, fn_num, fn_imei, keep):
    """Recursively mask phone numbers / IMEIs in a findings structure (numbers listed in `keep` stay visible)."""
    if isinstance(obj, dict):
        if "type" in obj and "related" in obj:
            return _mask_finding(obj, fn_num, fn_imei, keep)
        out = {}
        for k, v in obj.items():
            if k in ("number", "a", "b") and isinstance(v, str):
                out[k] = v if _tail(v) in keep else fn_num(v)
            elif k == "imeis" and isinstance(v, list):
                out[k] = [fn_imei(x) for x in v]
            else:
                out[k] = _mask_any(v, fn_num, fn_imei, keep)
        return out
    if isinstance(obj, list):
        return [_mask_any(x, fn_num, fn_imei, keep) for x in obj]
    return obj


def case_findings(m, ref, case_row, user, mask=True, keep=None, include_notes=False):
    cid = case_row["id"]
    keep = {_tail(x) for x in (keep or []) if _tail(x)}
    with m.db() as c:
        sets = [dict(r) for r in c.execute("SELECT id,filename,sha256,rows_count,uploaded_at,owner FROM datasets WHERE case_id=? ORDER BY uploaded_at", (cid,)).fetchall()]
        rows = c.execute("SELECT r.* FROM records r JOIN datasets d ON d.id=r.dataset_id WHERE d.case_id=?", (cid,)).fetchall()
        notes = [dict(r) for r in c.execute("SELECT author,body,created_at FROM case_notes WHERE case_id=? ORDER BY created_at", (cid,)).fetchall()] if include_notes else []
    df = enrich(pd.DataFrame([dict(r) for r in rows])) if rows else pd.DataFrame()
    chain = m.verify_audit_chain()
    f = {"case": {"id": cid, "title": case_row["title"], "status": case_row["status"], "created_at": case_row["created_at"], "description": case_row["description"] or ""},
         "generated_at": datetime.now(timezone.utc).isoformat(), "generated_by": user["username"], "masked": bool(mask),
         "datasets": sets, "audit_chain": {"valid": chain["valid"], "entries": chain["entries"], "head_hash": chain["head_hash"]},
         "summary": {}, "top_numbers": [], "intersection": None, "swaps": None, "convoy": None, "towers": [], "hours": [0] * 24, "notes": notes,
         "disclaimer": "Descriptive analysis of authorized records. Presence on a tower is not proof of location or involvement. Findings are investigative leads and must be validated against the original records."}
    if df.empty:
        return f
    L = long_frame(df, "either")
    f["summary"] = {"datasets": len(sets), "records": int(len(df)), "distinct_numbers": int(L["number"].nunique()), "towers": int(df["tower_id"].nunique()),
                    "first": _iso(df["ts"].min()), "last": _iso(df["ts"].max())}
    top = L.groupby("number").size().sort_values(ascending=False).head(15)
    f["top_numbers"] = [{"number": n, "records": int(c_), "operator": ref.operator(n)["operator"], "circle": ref.operator(n)["circle"]} for n, c_ in top.items()]
    names = {s["id"]: s["filename"] for s in sets}
    if len(names) >= 2:
        f["intersection"] = analyze_intersection(df, names, ref, "caller", 0, 50)
    f["swaps"] = analyze_swaps(df, ref)
    f["swaps"]["findings"] = f["swaps"]["findings"][:30]
    f["convoy"] = analyze_convoy(df, 10, 3, "either", 15)
    f["towers"] = tower_table(df)[:60]
    ts = df.dropna(subset=["ts"])
    f["hours"] = [int((ts["ts"].dt.hour == h).sum()) for h in range(24)]
    if mask:
        masked = _mask_any({k: f[k] for k in ("top_numbers", "intersection", "swaps", "convoy")}, mask_number, mask_imei, keep)
        f.update(masked)
    return f


def build_court_pdf(f, extras_mod):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    st = getSampleStyleSheet()
    esc = lambda t: str(t if t is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    fmt = extras_mod._fmt
    story = []
    case = f["case"]
    story += [Paragraph("Forensic case report", st["Title"]), Paragraph(esc(case["title"]), st["Heading2"]),
              Paragraph(f"Case ID: {esc(case['id'])} &nbsp;|&nbsp; Status: {esc(case['status'])} &nbsp;|&nbsp; Opened: {esc(fmt(case['created_at']))}", st["Normal"]),
              Paragraph(esc(case["description"]), st["Normal"]),
              Paragraph(f"Generated {esc(fmt(f['generated_at']))} by {esc(f['generated_by'])}. Phone numbers {'are masked (middle digits hidden)' if f['masked'] else 'are shown in full'}.", st["Italic"]),
              Spacer(1, 8)]

    def table(title, head, rows, widths=None, limit=None, note=None):
        story.append(Paragraph(title, st["Heading2"]))
        if note:
            story.append(Paragraph(esc(note), st["Italic"]))
        if not rows:
            story.extend([Paragraph("None.", st["Normal"]), Spacer(1, 6)])
            return
        shown = rows[:limit] if limit else rows
        data = [head] + [[Paragraph(esc(x), st["BodyText"]) for x in r] for r in shown]
        t = Table(data, repeatRows=1, colWidths=widths)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2b2f8f")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                               ("GRID", (0, 0), (-1, -1), .3, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTSIZE", (0, 0), (-1, -1), 7)]))
        story.extend([t, Spacer(1, 8)])

    table("1. Evidence integrity (SHA-256 of each uploaded file)", ["File", "Rows", "Uploaded", "SHA-256"],
          [[d["filename"], d["rows_count"], fmt(d["uploaded_at"]), d["sha256"]] for d in f["datasets"]], widths=[110, 35, 90, 270])
    ac = f["audit_chain"]
    story.append(Paragraph(f"Audit chain: {'VALID' if ac['valid'] else 'BROKEN'} ({ac['entries']} entries). Head hash: {esc(ac['head_hash'] or 'n/a')}", st["Normal"]))
    s = f["summary"]
    if s:
        table("2. Summary", ["Datasets", "Records", "Distinct numbers", "Towers", "First record", "Last record"],
              [[s["datasets"], s["records"], s["distinct_numbers"], s["towers"], fmt(s["first"]), fmt(s["last"])]])
    table("3. Most active numbers", ["Number", "Records", "Operator", "Circle"], [[t["number"], t["records"], t["operator"], t["circle"]] for t in f["top_numbers"]])
    ix = f.get("intersection")
    if ix:
        table(f"4. Multi-dump intersection ({ix['count']} numbers in at least {ix['required']} of {ix['selected']} dumps)", ["Number", "Dumps", "Records", "Towers", "Devices"],
              [[r["number"], f"{r['datasets']}/{ix['selected']}", r["records"], r["towers"], ", ".join(r["devices"]) or ", ".join(r["imeis"][:2])] for r in ix["results"]], limit=40)
    sw = f.get("swaps") or {}
    table("5. IMEI / SIM change indicators", ["Severity", "Finding", "Key", "Related (first seen)"],
          [[x["severity"].upper(), x["title"], x["key"], "; ".join(f"{r['value']} ({fmt(r['first_seen'])[:10]})" for r in x["related"][:4])] for x in sw.get("findings", [])],
          limit=30, note=sw.get("message") or None)
    cv = f.get("convoy") or {}
    table("6. Possible co-travelers", ["Number A", "Number B", "Shared towers", "Match %", "Same order %", "Est. speed km/h"],
          [[r["a"], r["b"], r["shared_towers"], r["match_pct"], r["same_order_pct"], r["est_speed_kmh"] if r["est_speed_kmh"] is not None else ""] for r in cv.get("results", [])],
          limit=15, note="Numbers seen on the same towers close in time. Can be coincidence.")
    story += [Paragraph("7. Tower map (plain coordinate plot)", st["Heading2"]), extras_mod.map_drawing([], f["towers"]), Spacer(1, 8)]
    table("8. Towers", ["Tower", "Records", "Latitude", "Longitude", "Azimuth"],
          [[t["tower_id"], t["records"], "" if t["latitude"] is None else f"{t['latitude']:.5f}", "" if t["longitude"] is None else f"{t['longitude']:.5f}",
            "" if t["azimuth"] is None else f"{t['azimuth']:.0f}"] for t in f["towers"]], limit=40)
    hrs = f["hours"]
    table("9. Activity by hour of day", ["Hour"] + [f"{h:02d}" for h in range(24)], [["Events"] + hrs])
    if f["notes"]:
        table("10. Analyst notes", ["Author", "Note", "Time"], [[n["author"], n["body"], fmt(n["created_at"])] for n in f["notes"]])
    story.append(Paragraph(esc(f["disclaimer"]), st["Italic"]))
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, title="Forensic case report", leftMargin=28, rightMargin=28).build(story)
    return buf.getvalue()


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------
class ShareBody(BaseModel):
    case_id: str
    expires_hours: int = 24
    password: Optional[str] = None
    mask_pii: bool = True
    target_numbers: list[str] = []
    include_notes: bool = False


class OpenBody(BaseModel):
    password: Optional[str] = None


class AuditBody(BaseModel):
    action: str


def install(app, m):
    """Register all v2.8 forensic routes on ``app``. ``m`` is the main module."""
    ref = RefTables(m.DB_PATH.parent / "reference")

    with m.db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS report_shares(
            id TEXT PRIMARY KEY, token_hash TEXT UNIQUE, case_id TEXT, owner TEXT, title TEXT, pw_salt TEXT, pw_hash TEXT,
            expires_at TEXT, mask_pii INTEGER DEFAULT 1, snapshot_json TEXT, created_at TEXT, revoked INTEGER DEFAULT 0,
            views INTEGER DEFAULT 0, last_view TEXT, fails INTEGER DEFAULT 0, locked_until TEXT)""")

    def frame(user, ids=None):
        df = m.records_frame(user)
        if df.empty:
            return df
        if ids:
            df = df[df["dataset_id"].isin(ids)]
        return enrich(df) if not df.empty else df

    def id_list(s):
        return [x.strip() for x in (s or "").split(",") if x.strip()]

    def dataset_names(ids=None):
        with m.db() as c:
            rows = c.execute("SELECT id,filename FROM datasets").fetchall()
        return {r["id"]: r["filename"] for r in rows if not ids or r["id"] in ids}

    @app.get("/api/forensics/overview")
    def fx_overview(user=Depends(m.current_user)):
        df = frame(user)
        towers = tower_table(df) if len(df) else []
        return {"records": int(len(df)), "imei_columns": bool(len(df) and df["imei"].notna().any()), "imsi_columns": bool(len(df) and df["imsi"].notna().any()),
                "sector_towers": sum(1 for t in towers if t["azimuth"] is not None), "lookup": ref.size()}

    @app.get("/api/forensics/intersection")
    def fx_intersection(dataset_ids: str, party: str = "caller", min_sets: int = 0, user=Depends(m.current_user)):
        ids = id_list(dataset_ids)
        df = frame(user, ids)
        present = [i for i in ids if len(df) and (df["dataset_id"] == i).any()]
        if len(present) < 2:
            raise HTTPException(400, "Select at least two of your uploaded datasets that contain records")
        res = analyze_intersection(df, dataset_names(present), ref, party, min_sets)
        m.audit(user["username"], "FORENSIC_INTERSECTION", f"sets={len(present)} hits={res['count']}")
        res["note"] = "Presence in several dumps is a lead, not proof. Many people share coverage areas."
        return res

    @app.get("/api/forensics/imei-swaps")
    def fx_swaps(dataset_ids: str = "", user=Depends(m.current_user)):
        df = frame(user, id_list(dataset_ids))
        if df.empty:
            return {"imei_available": False, "imsi_available": False, "count": 0, "findings": [], "message": "No records uploaded yet."}
        res = analyze_swaps(df, ref)
        m.audit(user["username"], "FORENSIC_SWAPS", f"findings={res['count']}")
        return res

    @app.get("/api/forensics/convoy")
    def fx_convoy(window_min: int = 10, min_shared: int = 3, max_gap_min: int = 120, party: str = "either", targets: str = "", dataset_ids: str = "", user=Depends(m.current_user)):
        window_min = max(1, min(window_min, 240))
        min_shared = max(2, min(min_shared, 50))
        max_gap_min = max(1, min(max_gap_min, 1440))
        df = frame(user, id_list(dataset_ids))
        if df.empty:
            return {"count": 0, "results": [], "notes": ["No records uploaded yet."]}
        res = analyze_convoy(df, window_min, min_shared, party, 100, id_list(targets), max_gap_min)
        m.audit(user["username"], "FORENSIC_CONVOY", f"window={window_min} min_shared={min_shared} hits={res['count']}")
        return res

    @app.get("/api/forensics/pattern")
    def fx_pattern(number: str = "", party: str = "either", dataset_ids: str = "", user=Depends(m.current_user)):
        df = frame(user, id_list(dataset_ids))
        if df.empty:
            return {"total": 0, "hours": []}
        return analyze_pattern(df, number, party)

    @app.get("/api/forensics/sectors")
    def fx_sectors(dataset_ids: str = "", user=Depends(m.current_user)):
        df = frame(user, id_list(dataset_ids))
        towers = tower_table(df) if len(df) else []
        return {"towers": towers, "with_coordinates": sum(1 for t in towers if t["latitude"] is not None),
                "with_azimuth": sum(1 for t in towers if t["azimuth"] is not None),
                "note": "Wedges are drawn only for towers whose uploaded file has an azimuth column. Beamwidth defaults to 65 degrees when absent."}

    @app.get("/api/forensics/playback")
    def fx_playback(number: str, party: str = "either", start: str = "", end: str = "", dataset_ids: str = "", user=Depends(m.current_user)):
        if len(_tail(number)) < 5:
            raise HTTPException(400, "Enter the mobile number to replay")
        df = frame(user, id_list(dataset_ids))
        if df.empty:
            return {"number": number, "count": 0, "events": [], "skipped_without_coordinates": 0, "truncated": False}
        res = playback_events(df, number, party, start, end)
        m.audit(user["username"], "FORENSIC_PLAYBACK", f"events={res['count']}")
        return res

    @app.get("/api/forensics/export.kml")
    def fx_kml(scope: str = "towers", number: str = "", fmt: str = "kml", sectors: bool = True, sector_km: float = 1.5, dataset_ids: str = "", user=Depends(m.current_user)):
        if scope not in ("towers", "path"):
            raise HTTPException(400, "scope must be towers or path")
        fmt = "kmz" if fmt == "kmz" else "kml"
        df = frame(user, id_list(dataset_ids))
        if df.empty:
            raise HTTPException(404, "No records to export")
        towers = tower_table(df)
        sector_km = max(0.1, min(sector_km, 30.0))
        if not sectors:
            towers = [{**t, "azimuth": None} for t in towers]
        path = None
        if scope == "path":
            if len(_tail(number)) < 5:
                raise HTTPException(400, "Enter the mobile number whose path you want to export")
            path = playback_events(df, number, "either")["events"]
            if not path:
                raise HTTPException(404, "No located events for that number")
            towers = [t for t in towers if t["tower_id"] in {e["tower_id"] for e in path}]
        m.audit(user["username"], "FORENSIC_KML_EXPORT", f"scope={scope} towers={len(towers)}")
        return kml_response(build_kml("Tower dump " + scope, towers, sector_km, 65, path, "Path " + mask_number(number)), f"tower-dump-{scope}", fmt)

    @app.post("/api/forensics/geofence")
    def fx_geofence(body: GeoBody, user=Depends(m.current_user)):
        df = frame(user, body.dataset_ids)
        if df.empty:
            return {"towers": [], "records": 0, "numbers": 0, "sample": []}
        towers, rec = geofence_filter(df, body)
        L = long_frame(rec, "either") if len(rec) else rec
        m.audit(user["username"], "FORENSIC_GEOFENCE", f"shape={body.shape} towers={len(towers)} records={len(rec)}")
        sample = [{"timestamp": r.timestamp, "caller": r.caller, "receiver": r.receiver, "tower_id": r.tower_id, "event_type": r.event_type} for r in rec.head(200).itertuples()]
        return {"towers": towers, "records": int(len(rec)), "numbers": int(L["number"].nunique()) if len(rec) else 0, "sample": sample}

    @app.post("/api/forensics/geofence/export.csv")
    def fx_geofence_csv(body: GeoBody, user=Depends(m.current_user)):
        df = frame(user, body.dataset_ids)
        if df.empty:
            raise HTTPException(404, "No records to export")
        _, rec = geofence_filter(df, body)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "dataset_id", "caller", "receiver", "timestamp", "duration", "tower_id", "latitude", "longitude", "event_type", "imei", "imsi"])
        for r in rec.itertuples():
            w.writerow([r.id, r.dataset_id, r.caller, r.receiver, r.timestamp, r.duration, r.tower_id, r.latitude, r.longitude, r.event_type, r.imei or "", r.imsi or ""])
        m.audit(user["username"], "FORENSIC_GEOFENCE_EXPORT", f"records={len(rec)}")
        return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="geofence-records.csv"'})

    # ---------------- lookups ----------------
    @app.get("/api/forensics/lookup")
    def fx_lookup(imei: str = "", msisdn: str = "", user=Depends(m.current_user)):
        out = {"tables": ref.size()}
        if imei:
            out["imei"] = {"input": imei, "luhn_valid": luhn_ok(_digits(imei)), "device": ref.device(imei)}
        if msisdn:
            out["msisdn"] = {"input": msisdn, **ref.operator(msisdn)}
        return out

    @app.post("/api/forensics/lookup/import")
    async def fx_lookup_import(kind: str, file: UploadFile = File(...), mode: str = "replace", user=Depends(m.admin_user)):
        if kind not in ("tac", "prefix"):
            raise HTTPException(400, "kind must be tac or prefix")
        raw = (await file.read())
        if len(raw) > 8 * 1024 * 1024:
            raise HTTPException(413, "File is larger than 8 MB")
        text = raw.decode("utf-8-sig", errors="replace")
        lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
        rows = list(csv.DictReader(lines))
        need = {"tac", "brand", "model"} if kind == "tac" else {"prefix", "operator", "circle"}
        if not rows or not need <= {(k or "").strip().lower() for k in rows[0]}:
            raise HTTPException(400, "Header must be: " + ("tac,brand,model" if kind == "tac" else "prefix,operator,circle"))
        name = "tac.csv" if kind == "tac" else "msisdn_prefix.csv"
        d = ref.user_dir
        d.mkdir(parents=True, exist_ok=True)
        target = d / name
        if mode == "append" and target.exists():
            text = target.read_text(encoding="utf-8") + "\n" + "\n".join(lines[1:])
        else:
            text = "\n".join(lines)
        target.write_text(text, encoding="utf-8")
        m.audit(user["username"], "FORENSIC_LOOKUP_IMPORT", f"{name} rows={len(rows)} mode={mode}")
        return {"imported": len(rows), "tables": ref.size()}

    @app.post("/api/forensics/audit-note")
    def fx_audit_note(body: AuditBody, user=Depends(m.current_user)):
        allowed = {"unmask_numbers": "FORENSIC_UNMASK_ON_SCREEN"}
        if body.action not in allowed:
            raise HTTPException(400, "Unknown action")
        m.audit(user["username"], allowed[body.action], "")
        return {"ok": True}

    # ---------------- court-ready PDF ----------------
    from . import extras as _extras

    @app.get("/api/cases/{case_id}/court-report.pdf")
    def court_pdf(case_id: str, mask: bool = True, include_notes: bool = False, user=Depends(m.current_user)):
        with m.db() as c:
            case = m.get_case(c, case_id, user)
        f = case_findings(m, ref, case, user, mask=mask, include_notes=include_notes)
        pdf = build_court_pdf(f, _extras)
        m.audit(user["username"], "FORENSIC_COURT_REPORT", f"case={case_id} masked={mask}")
        return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="court-report-{case_id[:8]}.pdf"'})

    # ---------------- protected share links ----------------
    def share_base(request):
        return (m.PUBLIC_BASE_URL or m._auto_public_base(request)).rstrip("/")

    @app.post("/api/forensics/shares")
    def share_create(body: ShareBody, request: Request, user=Depends(m.current_user)):
        hours = max(1, min(int(body.expires_hours), 24 * 30))
        pw = (body.password or "").strip()
        if pw and len(pw) < 8:
            raise HTTPException(400, "Share password must be at least 8 characters")
        with m.db() as c:
            case = m.get_case(c, body.case_id, user)
        f = case_findings(m, ref, case, user, mask=body.mask_pii, keep=body.target_numbers, include_notes=body.include_notes)
        snap = json.dumps(f, default=str)
        if len(snap) > 3_000_000:
            raise HTTPException(413, "The report is too large to share as a link; export the PDF instead")
        token = secrets.token_urlsafe(32)
        sid = str(uuid.uuid4())
        salt, ph = m.hash_pw(pw) if pw else (None, None)
        expires = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()
        with m.db() as c:
            c.execute("INSERT INTO report_shares(id,token_hash,case_id,owner,title,pw_salt,pw_hash,expires_at,mask_pii,snapshot_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                      (sid, hashlib.sha256(token.encode()).hexdigest(), body.case_id, user["username"], case["title"], salt, ph, expires, int(body.mask_pii), snap, m.now()))
        m.audit(user["username"], "FORENSIC_SHARE_CREATE", f"id={sid} case={body.case_id} hours={hours} pw={bool(pw)} masked={body.mask_pii}")
        base = share_base(request)
        return {"id": sid, "link": f"{base}/r/{token}", "expires_at": expires, "password_protected": bool(pw), "masked": body.mask_pii,
                "public": not m._is_local_base(base) and base.startswith("https://"),
                "note": "The link is shown only once. The shared view is a read-only snapshot taken now."}

    @app.get("/api/forensics/shares")
    def share_list(user=Depends(m.current_user)):
        with m.db() as c:
            rows = (c.execute("SELECT * FROM report_shares ORDER BY created_at DESC LIMIT 200") if m.is_admin(user)
                    else c.execute("SELECT * FROM report_shares WHERE owner=? ORDER BY created_at DESC LIMIT 200", (user["username"],))).fetchall()
        now = datetime.now(timezone.utc).isoformat()
        out = [{"id": r["id"], "title": r["title"], "case_id": r["case_id"], "owner": r["owner"], "created_at": r["created_at"], "expires_at": r["expires_at"],
                "password_protected": bool(r["pw_hash"]), "masked": bool(r["mask_pii"]), "views": r["views"], "last_view": r["last_view"],
                "status": "revoked" if r["revoked"] else "expired" if r["expires_at"] < now else "active"} for r in rows]
        return {"shares": out}

    @app.post("/api/forensics/shares/{sid}/revoke")
    def share_revoke(sid: str, user=Depends(m.current_user)):
        with m.db() as c:
            r = c.execute("SELECT owner FROM report_shares WHERE id=?", (sid,)).fetchone()
            if not r or (not m.is_admin(user) and r["owner"] != user["username"]):
                raise HTTPException(404, "Share not found")
            c.execute("UPDATE report_shares SET revoked=1 WHERE id=?", (sid,))
        m.audit(user["username"], "FORENSIC_SHARE_REVOKE", f"id={sid}")
        return {"id": sid, "status": "revoked"}

    def share_row(token):
        with m.db() as c:
            return c.execute("SELECT * FROM report_shares WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()

    def usable(row):
        if not row:
            raise HTTPException(404, "This link is not available")
        if row["revoked"] or row["expires_at"] < datetime.now(timezone.utc).isoformat():
            raise HTTPException(410, "This link has expired or was withdrawn")

    @app.get("/r/{token}", include_in_schema=False)
    def share_page(token: str):
        return FileResponse(str(m.FRONTEND / "rshare.html"), headers={"Cache-Control": "no-cache, must-revalidate"})

    @app.get("/api/rshare/{token}/meta")
    def share_meta(token: str):
        row = share_row(token)
        usable(row)
        return {"title": row["title"], "password_required": bool(row["pw_hash"]), "expires_at": row["expires_at"], "masked": bool(row["mask_pii"])}

    @app.post("/api/rshare/{token}/open")
    def share_open(token: str, body: OpenBody):
        row = share_row(token)
        usable(row)
        now = datetime.now(timezone.utc)
        if row["locked_until"] and row["locked_until"] > now.isoformat():
            raise HTTPException(429, "Too many wrong passwords. Try again later.")
        if row["pw_hash"]:
            ok = hmac.compare_digest(m.hash_pw(body.password or "", row["pw_salt"])[1], row["pw_hash"])
            if not ok:
                fails = (row["fails"] or 0) + 1
                lock = (now + timedelta(minutes=15)).isoformat() if fails >= 5 else None
                with m.db() as c:
                    c.execute("UPDATE report_shares SET fails=?, locked_until=? WHERE id=?", (0 if lock else fails, lock, row["id"]))
                m.audit("recipient", "FORENSIC_SHARE_BAD_PASSWORD", f"id={row['id']}")
                raise HTTPException(401, "Incorrect password")
        with m.db() as c:
            c.execute("UPDATE report_shares SET views=views+1, last_view=?, fails=0 WHERE id=?", (now.isoformat(), row["id"]))
        m.audit("recipient", "FORENSIC_SHARE_VIEW", f"id={row['id']}")
        return {"title": row["title"], "expires_at": row["expires_at"], "masked": bool(row["mask_pii"]), "report": json.loads(row["snapshot_json"])}

    return {"ref": ref}
