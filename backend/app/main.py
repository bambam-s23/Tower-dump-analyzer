from __future__ import annotations
import os, json, csv, io, hmac, hashlib, secrets, sqlite3, uuid, re, time, threading, math
from contextvars import ContextVar
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional
from collections import Counter, defaultdict

import numpy as np
import pandas as pd
from dotenv import load_dotenv
from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Depends, Header, Request
from fastapi.responses import HTMLResponse, FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet

BASE = Path(__file__).resolve().parents[2]
load_dotenv(BASE / ".env")
# Vercel Functions have an ephemeral, writable /tmp directory. Never attempt to
# create SQLite/upload folders inside the read-only deployment bundle.
ON_VERCEL = os.getenv("VERCEL", "").lower() == "1"
_default_db = "/tmp/tower-dump-analyzer/tower_dump.db" if ON_VERCEL else "data/tower_dump.db"
_default_uploads = "/tmp/tower-dump-analyzer/uploads" if ON_VERCEL else "storage/uploads"
DB_PATH = Path(os.getenv("DATABASE_PATH", _default_db))
if not DB_PATH.is_absolute(): DB_PATH = BASE / DB_PATH
UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", _default_uploads))
if not UPLOAD_DIR.is_absolute(): UPLOAD_DIR = BASE / UPLOAD_DIR
# Vercel's default request-body limit is 4.5 MB. Keep individual uploads below
# that limit; a batch's combined multipart body must also fit.
MAX_MB = int(os.getenv("MAX_UPLOAD_MB", "3" if ON_VERCEL else "50"))
FRONTEND = BASE / "frontend"
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

def _load_secret() -> bytes:
    """Use SECRET_KEY if it is strong; otherwise generate one once and persist it (never a known default)."""
    env = os.getenv("SECRET_KEY", "").strip()
    if len(env) >= 32 and "replace-this" not in env:
        return env.encode()
    f = DB_PATH.parent / ".secret_key"
    if f.exists() and len(f.read_text().strip()) >= 32:
        return f.read_text().strip().encode()
    key = secrets.token_hex(32)
    f.write_text(key)
    try: os.chmod(f, 0o600)
    except OSError: pass
    return key.encode()

SECRET = _load_secret()
ALLOW_REGISTRATION = os.getenv("ALLOW_REGISTRATION", "true").lower() not in ("0", "false", "no")
MAX_FAILS = int(os.getenv("MAX_LOGIN_FAILURES", "5"))
LOCK_SECONDS = int(os.getenv("LOGIN_LOCK_SECONDS", "900"))
PBKDF2_ITER = 180000
CASE_CTX: ContextVar[Optional[str]] = ContextVar("case_ctx", default=None)

app = FastAPI(title="Tower Dump Analyzer Advanced +++", version="2.3.0",
              description="Authorized CDR and tower-data analysis platform")
app.add_middleware(CORSMiddleware, allow_origins=["http://127.0.0.1:8000","http://localhost:8000"],
                   allow_credentials=True, allow_methods=["*"], allow_headers=["*"])
@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    path = request.url.path
    if path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    elif path in ("/", "/health") or path.startswith("/share/") or path.startswith("/r/") or path.startswith("/static/"):
        # Always revalidate pages/JS/CSS so a reopened site or tunnel never shows stale files
        resp.headers["Cache-Control"] = "no-cache, must-revalidate"
    return resp

app.mount("/static", StaticFiles(directory=str(FRONTEND / "static")), name="static")

ALIASES = {
    "caller": ["caller","calling_number","a_party","msisdn_a","from","source_number","phone_number"],
    "receiver": ["receiver","called_number","b_party","msisdn_b","to","destination_number","other_number"],
    "timestamp": ["timestamp","datetime","call_datetime","date_time","start_time","event_time","date"],
    "duration": ["duration","duration_seconds","call_duration","seconds","call_length"],
    "tower_id": ["tower_id","cell_id","cellid","cgi","site_id","lac_cell_id"],
    "latitude": ["latitude","lat","tower_latitude"],
    "longitude": ["longitude","lon","lng","tower_longitude"],
    "event_type": ["event_type","call_type","type","direction","event"],
    "dataset_tag": ["dataset","source_file"]
}

def now():
    return datetime.now(timezone.utc).isoformat()

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def _add_col(c, table, col, ddl):
    cols = [r[1] for r in c.execute(f"PRAGMA table_info({table})")]
    if col not in cols: c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

def hash_pw(password: str, salt: Optional[str] = None):
    salt = salt or secrets.token_hex(16)
    return salt, hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), PBKDF2_ITER).hex()

def hash_pin(pin: str, salt: Optional[str] = None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(salt), PBKDF2_ITER).hex()
    return salt, digest

def validate_pin(pin: str):
    if not re.fullmatch(r"\d{5}", pin or ""):
        raise HTTPException(400, "PIN must contain exactly 5 digits")

def check_password_policy(password: str, username: str = ""):
    if len(password) < 12: raise HTTPException(400, "Password must be at least 12 characters")
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 3: raise HTTPException(400, "Use at least 3 of: lowercase, uppercase, digits, symbols")
    if username and username.lower() in password.lower(): raise HTTPException(400, "Password must not contain the username")

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, salt TEXT, password_hash TEXT, role TEXT DEFAULT 'analyst', created_at TEXT);
        CREATE TABLE IF NOT EXISTS datasets(id TEXT PRIMARY KEY, filename TEXT, sha256 TEXT, rows_count INTEGER, columns_json TEXT, uploaded_at TEXT, owner TEXT);
        CREATE TABLE IF NOT EXISTS records(id INTEGER PRIMARY KEY, dataset_id TEXT, caller TEXT, receiver TEXT, timestamp TEXT, duration REAL, tower_id TEXT, latitude REAL, longitude REAL, event_type TEXT, raw_json TEXT);
        CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, title TEXT, description TEXT, status TEXT, created_at TEXT, owner TEXT);
        CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, case_id TEXT, filename TEXT, sha256 TEXT, size_bytes INTEGER, stored_path TEXT, added_at TEXT, owner TEXT);
        CREATE TABLE IF NOT EXISTS custody(id INTEGER PRIMARY KEY, evidence_id TEXT, action TEXT, actor TEXT, note TEXT, event_at TEXT);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, actor TEXT, action TEXT, detail TEXT, event_at TEXT);
        """)
        # Non-destructive migrations for databases created by earlier versions
        _add_col(c, "users", "must_change", "INTEGER DEFAULT 0")
        _add_col(c, "users", "active", "INTEGER DEFAULT 1")
        _add_col(c, "users", "pin_salt", "TEXT")
        _add_col(c, "users", "pin_hash", "TEXT")
        _add_col(c, "datasets", "case_id", "TEXT")
        _add_col(c, "datasets", "rejected_rows", "INTEGER DEFAULT 0")
        _add_col(c, "audit", "prev_hash", "TEXT")
        _add_col(c, "audit", "entry_hash", "TEXT")
        c.execute("CREATE TABLE IF NOT EXISTS case_notes(id TEXT PRIMARY KEY, case_id TEXT, author TEXT, body TEXT, created_at TEXT)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_notes_case ON case_notes(case_id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_records_dataset ON records(dataset_id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_records_tower ON records(tower_id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_records_ts ON records(timestamp)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_datasets_owner ON datasets(owner, case_id)")
        if not c.execute("SELECT id FROM users LIMIT 1").fetchone():
            using_default_password = not bool(os.getenv("ADMIN_PASSWORD"))
            pw = os.getenv("ADMIN_PASSWORD") or "password"
            salt, ph = hash_pw(pw)
            c.execute("INSERT INTO users(username,salt,password_hash,role,created_at,must_change,active) VALUES(?,?,?,?,?,?,1)",
                      ("admin", salt, ph, "admin", now(), 1 if using_default_password else 0))
            if using_default_password:
                print("\nDEFAULT LOCAL LOGIN: admin / password — change it immediately at first sign-in.\n")
        # Legacy databases: force a change if the old published default is still in use
        adm = c.execute("SELECT id,salt,password_hash FROM users WHERE username='admin'").fetchone()
        if adm and hash_pw("ChangeMe123!", adm["salt"])[1] == adm["password_hash"]:
            c.execute("UPDATE users SET must_change=1 WHERE id=?", (adm["id"],))
init_db()

_audit_lock = threading.Lock()

def audit(actor, action, detail=""):
    """Append a hash-chained audit entry: each entry commits to the previous one, so edits/deletions are detectable."""
    ts = now(); detail = (detail or "")[:1000]
    with _audit_lock:
        con = db()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT entry_hash FROM audit WHERE entry_hash IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
            prev = row[0] if row else "GENESIS"
            h = hashlib.sha256("|".join([prev, actor or "", action, detail, ts]).encode()).hexdigest()
            con.execute("INSERT INTO audit(actor,action,detail,event_at,prev_hash,entry_hash) VALUES(?,?,?,?,?,?)",
                        (actor, action, detail, ts, prev, h))
            con.commit()
        finally:
            con.close()

def verify_audit_chain():
    with db() as c:
        rows = c.execute("SELECT id,actor,action,detail,event_at,prev_hash,entry_hash FROM audit WHERE entry_hash IS NOT NULL ORDER BY id").fetchall()
    prev = "GENESIS"
    for r in rows:
        expected = hashlib.sha256("|".join([prev, r["actor"] or "", r["action"], r["detail"] or "", r["event_at"]]).encode()).hexdigest()
        if r["prev_hash"] != prev or r["entry_hash"] != expected:
            return {"valid": False, "entries": len(rows), "first_broken_id": r["id"], "head_hash": None}
        prev = r["entry_hash"]
    return {"valid": True, "entries": len(rows), "first_broken_id": None, "head_hash": prev if rows else None}

def make_token(username, role):
    payload = f"{username}|{role}|{int(datetime.now().timestamp())+43200}"
    sig = hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()
    return (payload + "|" + sig).encode().hex()

def _auth(authorization: Optional[str]):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Login required")
    try:
        raw = bytes.fromhex(authorization[7:]).decode()
        username, _role, expiry, sig = raw.split("|")
        payload = "|".join([username, _role, expiry])
        expected = hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected) or int(expiry) < int(datetime.now().timestamp()):
            raise ValueError()
        with db() as c:
            u = c.execute("SELECT username,role,must_change,active,pin_hash FROM users WHERE username=?", (username,)).fetchone()
        if not u or not u["active"]: raise ValueError()
        # Role always comes from the database, so demotions/deactivations take effect immediately.
        return {"username": u["username"], "role": u["role"], "must_change": bool(u["must_change"]),
                "must_set_pin": not bool(u["pin_hash"])}
    except Exception:
        raise HTTPException(401, "Invalid or expired session")

def session_user(authorization: Optional[str] = Header(None)):
    return _auth(authorization)

def current_user(authorization: Optional[str] = Header(None)):
    u = _auth(authorization)
    if u["must_change"]: raise HTTPException(403, "Password change required")
    if u.get("must_set_pin"): raise HTTPException(403, "Set your 5-digit PIN to continue")
    return u

def admin_user(user=Depends(current_user)):
    if user["role"] != "admin": raise HTTPException(403, "Administrator permission required")
    return user

async def case_scope(case_id: Optional[str] = None):
    """Global dependency: any endpoint accepts ?case_id= to restrict analysis to one case's datasets."""
    CASE_CTX.set(case_id)

app.router.dependencies.append(Depends(case_scope))

# ---- brute-force protection (in-memory, per username+IP)
_FAILS: dict = {}
def _lock_key(username, request): return f"{username.lower()}|{request.client.host if request.client else '-'}"
def _check_lock(key):
    f = _FAILS.get(key)
    if f and f["locked_until"] > time.time():
        raise HTTPException(429, f"Too many failed attempts. Try again in {int(f['locked_until']-time.time())//60+1} minute(s).")
def _record_fail(key):
    f = _FAILS.setdefault(key, {"n": 0, "locked_until": 0})
    f["n"] += 1
    if f["n"] >= MAX_FAILS: f["locked_until"] = time.time() + LOCK_SECONDS; f["n"] = 0

# ---- access helpers (owners see their own data; admins see everything)
def is_admin(user): return user["role"] == "admin"

def get_case(c, case_id, user):
    row = c.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if not row or (not is_admin(user) and row["owner"] != user["username"]):
        raise HTTPException(404, "Case not found")
    return row

def get_evidence(c, evidence_id, user):
    row = c.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    if not row or (not is_admin(user) and row["owner"] != user["username"]):
        raise HTTPException(404, "Evidence not found")
    return row

def dataset_scope(user, alias="d"):
    """SQL fragment + params restricting datasets to what this user may see (and the active ?case_id=)."""
    where, params = [], []
    if not is_admin(user): where.append(f"{alias}.owner=?"); params.append(user["username"])
    cid = CASE_CTX.get()
    if cid: where.append(f"{alias}.case_id=?"); params.append(cid)
    return (" WHERE " + " AND ".join(where)) if where else "", params

class AuthBody(BaseModel):
    username: str
    password: str
    pin: Optional[str] = None

class PasswordBody(BaseModel):
    current_password: str
    new_password: str

class PinBody(BaseModel):
    pin: str
    current_password: Optional[str] = None
    current_pin: Optional[str] = None

class NewUserBody(BaseModel):
    username: str
    password: str
    role: str = "analyst"

class NoteBody(BaseModel):
    body: str

class UserPatchBody(BaseModel):
    active: Optional[bool] = None
    role: Optional[str] = None
    new_password: Optional[str] = None

class CaseBody(BaseModel):
    title: str
    description: str = ""

class StatusBody(BaseModel):
    status: str

def canonicalize(df: pd.DataFrame):
    df = df.copy()
    df.columns = [str(x).strip().lower().replace(" ","_") for x in df.columns]
    mapping = {}
    for canonical, aliases in ALIASES.items():
        for col in df.columns:
            if col in aliases:
                mapping[col] = canonical
                break
    df = df.rename(columns=mapping)
    for col in ["caller","receiver","timestamp","duration","tower_id","latitude","longitude","event_type"]:
        if col not in df.columns: df[col] = None
    df["caller"] = df["caller"].astype("string").str.strip()
    df["receiver"] = df["receiver"].astype("string").str.strip()
    df["tower_id"] = df["tower_id"].astype("string").str.strip()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df["duration"] = pd.to_numeric(df["duration"], errors="coerce")
    df["latitude"] = pd.to_numeric(df["latitude"], errors="coerce")
    df["longitude"] = pd.to_numeric(df["longitude"], errors="coerce")
    return df

@app.get("/", response_class=HTMLResponse)
def home():
    return (FRONTEND / "index.html").read_text(encoding="utf-8")

@app.get("/api/health")
def health():
    return {"status":"online","app":"Tower Dump Analyzer","time":now()}

def _valid_username(username):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username): raise HTTPException(400, "Username must be 3–32 safe characters")

@app.post("/api/auth/register")
def register(body: AuthBody):
    if not ALLOW_REGISTRATION:
        raise HTTPException(403, "Self-registration is disabled. Ask an administrator to create your account.")
    username = body.username.strip(); _valid_username(username); check_password_policy(body.password, username)
    salt, ph = hash_pw(body.password)
    try:
        with db() as c:
            c.execute("INSERT INTO users(username,salt,password_hash,role,created_at,must_change,active) VALUES(?,?,?,?,?,0,1)",
                      (username, salt, ph, "analyst", now()))
    except sqlite3.IntegrityError: raise HTTPException(409, "Username already exists")
    audit(username, "REGISTER")
    return {"message": "Account created. Sign in to continue."}

@app.post("/api/auth/login")
def login(body: AuthBody, request: Request):
    username = body.username.strip()
    key = _lock_key(username, request); _check_lock(key)
    with db() as c: u = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    # Always hash, so response time does not reveal whether the username exists.
    _, ph = hash_pw(body.password, u["salt"] if u else "00" * 16)
    password_ok = bool(u and u["active"] and hmac.compare_digest(ph, u["password_hash"] if u else "x"))
    pin_ok = True
    if u and u["pin_hash"]:
        supplied_pin = body.pin or ""
        if not re.fullmatch(r"\d{5}", supplied_pin):
            pin_ok = False
        else:
            _, candidate_pin = hash_pin(supplied_pin, u["pin_salt"])
            pin_ok = hmac.compare_digest(candidate_pin, u["pin_hash"])
    if not password_ok or not pin_ok:
        _record_fail(key); audit(username[:64], "LOGIN_FAILED", request.client.host if request.client else "")
        raise HTTPException(401, "Invalid username, password, or 5-digit PIN")
    _FAILS.pop(key, None)
    audit(u["username"], "LOGIN")
    return {"token": make_token(u["username"], u["role"]), "username": u["username"], "role": u["role"],
            "must_change": bool(u["must_change"]), "must_set_pin": not bool(u["pin_hash"])}

@app.post("/api/auth/change-password")
def change_password(body: PasswordBody, user=Depends(session_user)):
    with db() as c: u = c.execute("SELECT * FROM users WHERE username=?", (user["username"],)).fetchone()
    if not hmac.compare_digest(hash_pw(body.current_password, u["salt"])[1], u["password_hash"]):
        audit(user["username"], "PASSWORD_CHANGE_FAILED"); raise HTTPException(401, "Current password is incorrect")
    if body.new_password == body.current_password: raise HTTPException(400, "New password must differ from the current one")
    check_password_policy(body.new_password, user["username"])
    salt, ph = hash_pw(body.new_password)
    with db() as c: c.execute("UPDATE users SET salt=?,password_hash=?,must_change=0 WHERE username=?", (salt, ph, user["username"]))
    audit(user["username"], "PASSWORD_CHANGED")
    return {"message": "Password updated"}

@app.post("/api/auth/set-pin")
def set_pin(body: PinBody, user=Depends(session_user)):
    validate_pin(body.pin)
    with db() as c:
        u = c.execute("SELECT * FROM users WHERE username=?", (user["username"],)).fetchone()
    if not u:
        raise HTTPException(404, "User account not found")
    if u["pin_hash"]:
        if not body.current_pin or not re.fullmatch(r"\d{5}", body.current_pin):
            raise HTTPException(400, "Enter your current 5-digit PIN")
        _, old_hash = hash_pin(body.current_pin, u["pin_salt"])
        if not hmac.compare_digest(old_hash, u["pin_hash"]):
            audit(user["username"], "PIN_CHANGE_FAILED")
            raise HTTPException(401, "Current PIN is incorrect")
    # First-time PIN setup is authorized by the freshly authenticated, signed session.
    salt, digest = hash_pin(body.pin)
    with db() as c:
        c.execute("UPDATE users SET pin_salt=?,pin_hash=? WHERE username=?", (salt, digest, user["username"]))
    audit(user["username"], "PIN_SET" if not u["pin_hash"] else "PIN_CHANGED")
    return {"message": "5-digit PIN saved securely"}

@app.get("/api/admin/users")
def admin_list_users(user=Depends(admin_user)):
    with db() as c: rows = c.execute("SELECT username,role,active,must_change,created_at FROM users ORDER BY id").fetchall()
    return {"users": [dict(r) for r in rows]}

@app.post("/api/admin/users")
def admin_create_user(body: NewUserBody, user=Depends(admin_user)):
    username = body.username.strip(); _valid_username(username); check_password_policy(body.password, username)
    if body.role not in ("analyst", "admin"): raise HTTPException(400, "Role must be analyst or admin")
    salt, ph = hash_pw(body.password)
    try:
        with db() as c:
            c.execute("INSERT INTO users(username,salt,password_hash,role,created_at,must_change,active) VALUES(?,?,?,?,?,1,1)",
                      (username, salt, ph, body.role, now()))
    except sqlite3.IntegrityError: raise HTTPException(409, "Username already exists")
    audit(user["username"], "ADMIN_CREATE_USER", f"{username}:{body.role}")
    return {"message": "User created; they must change the password at first sign-in."}

@app.patch("/api/admin/users/{username}")
def admin_patch_user(username: str, body: UserPatchBody, user=Depends(admin_user)):
    with db() as c:
        t = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not t: raise HTTPException(404, "User not found")
        if username == user["username"] and (body.active is False or (body.role and body.role != "admin")):
            raise HTTPException(400, "You cannot deactivate or demote your own account")
        if body.role is not None:
            if body.role not in ("analyst", "admin"): raise HTTPException(400, "Role must be analyst or admin")
            c.execute("UPDATE users SET role=? WHERE username=?", (body.role, username))
        if body.active is not None: c.execute("UPDATE users SET active=? WHERE username=?", (1 if body.active else 0, username))
        if body.new_password:
            check_password_policy(body.new_password, username)
            salt, ph = hash_pw(body.new_password)
            c.execute("UPDATE users SET salt=?,password_hash=?,must_change=1 WHERE username=?", (salt, ph, username))
    audit(user["username"], "ADMIN_UPDATE_USER", f"{username}:{body.model_dump(exclude={'new_password'})}{' pw_reset' if body.new_password else ''}")
    return {"message": "User updated"}

def _read_csv(content: bytes):
    """Parse CSV, keeping an exact count of rows that could not be parsed (never silently dropped)."""
    bad = []
    def on_bad(line): bad.append(line); return None
    last = None
    for enc in ("utf-8-sig", "latin-1"):
        try:
            df = pd.read_csv(io.BytesIO(content), dtype=str, engine="python", on_bad_lines=on_bad, encoding=enc)
            return df, bad, enc
        except UnicodeDecodeError as e: last = e
    raise ValueError(f"Unsupported text encoding: {last}")

@app.post("/api/upload")
async def upload_files(files: list[UploadFile] = File(...), case_id: Optional[str] = Form(None), user=Depends(current_user)):
    if len(files) < 1: raise HTTPException(400,"Select at least 1 CSV file.")
    if len(files) > 23: raise HTTPException(400,"Maximum 23 CSV files per batch.")
    if case_id:
        with db() as c: get_case(c, case_id, user)
    batch = []
    for f in files:
        if not f.filename.lower().endswith(".csv"): raise HTTPException(400,f"{f.filename}: only CSV files are accepted")
        content = await f.read()
        if len(content) > MAX_MB*1024*1024: raise HTTPException(413,f"{f.filename}: exceeds {MAX_MB} MB")
        try:
            df, bad, _enc = _read_csv(content)
            if df.empty: raise ValueError("No data rows found")
            normalized = canonicalize(df)
            if not normalized[["caller","receiver","tower_id","timestamp"]].notna().any().any():
                raise ValueError("No recognizable columns (caller/receiver/timestamp/tower). See supported aliases in the README.")
        except HTTPException: raise
        except Exception as e: raise HTTPException(400,f"Could not read {f.filename}: {e}")
        dsid = str(uuid.uuid4())
        safe_name = Path(f.filename).name
        stored = UPLOAD_DIR / f"{dsid}_{safe_name}"
        stored.write_bytes(content)
        sha = hashlib.sha256(content).hexdigest()
        batch.append((dsid, safe_name, sha, normalized, list(df.columns), df, len(bad)))
    report = []
    with db() as c:
        for dsid,name,sha,norm,cols,orig,rejected in batch:
            c.execute("INSERT INTO datasets(id,filename,sha256,rows_count,columns_json,uploaded_at,owner,case_id,rejected_rows) VALUES(?,?,?,?,?,?,?,?,?)",
                      (dsid,name,sha,len(norm),json.dumps(cols),now(),user["username"],case_id,rejected))
            clean = lambda ser: ser.astype(object).where(ser.notna(), None)
            ts = norm["timestamp"].map(lambda t: t.isoformat() if pd.notna(t) else None)
            raw = orig.astype(object).where(orig.notna(), None).to_dict("records")
            rows = list(zip([dsid]*len(norm), clean(norm["caller"]), clean(norm["receiver"]), ts, clean(norm["duration"]),
                            clean(norm["tower_id"]), clean(norm["latitude"]), clean(norm["longitude"]), clean(norm["event_type"]),
                            [json.dumps(r, default=str) for r in raw]))
            c.executemany("""INSERT INTO records(dataset_id,caller,receiver,timestamp,duration,tower_id,latitude,longitude,event_type,raw_json)
                             VALUES(?,?,?,?,?,?,?,?,?,?)""", rows)
            report.append({"id":dsid,"filename":name,"sha256":sha,"rows":len(norm),"rejected_rows":rejected,
                           "invalid_timestamps":int(norm["timestamp"].isna().sum()),"case_id":case_id})
    audit(user["username"],"UPLOAD_BATCH",json.dumps([{"f":r["filename"],"sha":r["sha256"][:16],"rows":r["rows"]} for r in report])[:900])
    return {"message":"Upload completed","datasets":report}

def records_frame(user=None):
    """Records visible to this user (own datasets; admins see all), optionally narrowed by ?case_id=."""
    if user is None: raise RuntimeError("records_frame requires the authenticated user")
    cid = CASE_CTX.get()
    if cid:
        with db() as c: get_case(c, cid, user)
    where, params = dataset_scope(user)
    with db() as c:
        rows = c.execute("SELECT r.* FROM records r JOIN datasets d ON d.id=r.dataset_id" + where, params).fetchall()
    return pd.DataFrame([dict(r) for r in rows])

@app.get("/api/dashboard")
def dashboard(user=Depends(current_user)):
    where, params = dataset_scope(user)
    own = "" if is_admin(user) else " WHERE owner=?"; oparams = [] if is_admin(user) else [user["username"]]
    with db() as c:
        ds = c.execute("SELECT d.id,d.filename,d.sha256,d.rows_count,d.uploaded_at,d.case_id,d.rejected_rows FROM datasets d" + where + " ORDER BY d.uploaded_at DESC", params).fetchall()
        cases = c.execute("SELECT COUNT(*) n FROM cases" + own, oparams).fetchone()["n"]
        evidence = c.execute("SELECT COUNT(*) n FROM evidence" + own, oparams).fetchone()["n"]
        total = c.execute("SELECT COUNT(*) n FROM records r JOIN datasets d ON d.id=r.dataset_id" + where, params).fetchone()["n"]
        towers = c.execute("SELECT COUNT(DISTINCT r.tower_id) n FROM records r JOIN datasets d ON d.id=r.dataset_id" + (where + " AND" if where else " WHERE") + " r.tower_id IS NOT NULL AND r.tower_id!='<NA>'", params).fetchone()["n"]
    return {"metrics":{"records":total,"datasets":len(ds),"towers":towers,"cases":cases,"evidence":evidence},
            "datasets":[dict(x) for x in ds],"system":{"status":"Operational","max_upload_mb":MAX_MB}}

@app.get("/api/analysis/overview")
def overview(user=Depends(current_user)):
    df=records_frame(user)
    if df.empty: return {"empty":True,"message":"Upload at least one CSV file to begin."}
    df["duration"]=pd.to_numeric(df["duration"],errors="coerce")
    by_type=df["event_type"].fillna("Unknown").value_counts().head(8)
    hourly={}
    if "timestamp" in df:
        ts=pd.to_datetime(df["timestamp"],errors="coerce",utc=True)
        hourly=ts.dt.hour.value_counts().sort_index().to_dict()
        hourly={str(k):int(v) for k,v in hourly.items()}
    top_towers=df["tower_id"].dropna().astype(str).value_counts().head(10)
    return {"empty":False,"event_types":{"labels":list(by_type.index),"values":[int(v) for v in by_type.values]},
            "hourly":{"labels":list(hourly.keys()),"values":list(hourly.values())},
            "top_towers":{"labels":list(top_towers.index),"values":[int(v) for v in top_towers.values]},
            "avg_duration":round(float(df["duration"].mean()),2) if df["duration"].notna().any() else None,
            "valid_timestamps":int(pd.to_datetime(df["timestamp"],errors="coerce",utc=True).notna().sum()),
            "missing_tower_ids":int(df["tower_id"].isna().sum())}

@app.get("/api/analysis/ai")
def ai_insights(user=Depends(current_user)):
    df=records_frame(user)
    if df.empty: return {"findings":[],"summary":"No uploaded records yet."}
    findings=[]
    duration=pd.to_numeric(df["duration"],errors="coerce").dropna()
    if len(duration)>=5:
        q1,q3=duration.quantile([.25,.75]); iqr=q3-q1
        out=int(((duration < q1-1.5*iqr)|(duration > q3+1.5*iqr)).sum())
        if out: findings.append({"severity":"medium","title":"Unusual duration values","detail":f"{out} records fall outside the 1.5×IQR duration range. Review data quality and context."})
    tower_counts=df["tower_id"].dropna().astype(str).value_counts()
    if len(tower_counts):
        top=tower_counts.index[0]; pct=round(tower_counts.iloc[0]/len(df)*100,1)
        findings.append({"severity":"info","title":"Highest-volume tower","detail":f"Tower {top} contains {int(tower_counts.iloc[0])} records ({pct}% of all records). This is descriptive, not proof of suspicious activity."})
    missing=int(df["timestamp"].isna().sum()) if "timestamp" in df else len(df)
    if missing: findings.append({"severity":"low","title":"Timestamp quality issue","detail":f"{missing} records have missing or unparseable timestamps."})
    dup=int(df.duplicated(subset=["caller","receiver","timestamp","tower_id"]).sum())
    if dup: findings.append({"severity":"low","title":"Potential duplicate records","detail":f"{dup} records share caller, receiver, timestamp and tower fields."})
    return {"findings":findings,"summary":f"Reviewed {len(df)} records using transparent statistical checks. Findings require human validation."}


@app.get("/api/analysis/live-monitor")
def live_monitor(limit: int = 40, user=Depends(current_user)):
    """Near-live view of the newest uploaded records; it is not a telecom live feed."""
    limit = max(1, min(limit, 200))
    df = records_frame(user)
    if df.empty:
        return {"total_records": 0, "calls": [], "ip_sessions": [], "metrics": {
            "incoming": 0, "outgoing": 0, "sms": 0, "with_tower": 0, "with_ip": 0
        }, "source": "uploaded_records"}
    df = df.copy()
    if "timestamp" in df:
        df["_ts"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
        df = df.sort_values("_ts", ascending=False, na_position="last")
    else:
        df["_ts"] = pd.NaT
    def clean(v):
        return None if pd.isna(v) or str(v) in ("<NA>", "nan", "None", "") else str(v)
    calls, ips = [], []
    for _, row in df.head(limit).iterrows():
        raw = {}
        try: raw = json.loads(row.get("raw_json") or "{}")
        except Exception: raw = {}
        raw_l = {str(k).lower(): v for k, v in raw.items()}
        ip = next((clean(raw_l[k]) for k in ("ip", "ip_address", "public_ip", "assigned_ip", "src_ip", "source_ip", "client_ip") if clean(raw_l.get(k))), None)
        item = {
            "id": int(row["id"]) if clean(row.get("id")) else None,
            "caller": clean(row.get("caller")), "receiver": clean(row.get("receiver")),
            "timestamp": clean(row.get("timestamp")), "duration_seconds": clean(row.get("duration")),
            "tower_id": clean(row.get("tower_id")), "latitude": clean(row.get("latitude")),
            "longitude": clean(row.get("longitude")), "event_type": clean(row.get("event_type")),
            "ip_address": ip
        }
        calls.append(item)
        if ip:
            ips.append({"ip_address": ip, "timestamp": item["timestamp"], "number": item["caller"] or item["receiver"],
                        "tower_id": item["tower_id"], "source_record_id": item["id"]})
    kinds = df.get("event_type", pd.Series(dtype=str)).fillna("").astype(str).str.lower()
    incoming = int(kinds.str.contains("incoming|inbound", regex=True).sum())
    outgoing = int(kinds.str.contains("outgoing|outbound", regex=True).sum())
    sms = int(kinds.str.contains("sms|message", regex=True).sum())
    with_tower = int(df.get("tower_id", pd.Series(dtype=str)).notna().sum())
    return {"total_records": int(len(df)), "calls": calls, "ip_sessions": ips[:limit],
            "metrics": {"incoming": incoming, "outgoing": outgoing, "sms": sms,
                        "with_tower": with_tower, "with_ip": len(ips)},
            "source": "uploaded_records"}

@app.get("/api/analysis/network")
def network(user=Depends(current_user)):
    df=records_frame(user)
    if df.empty:return {"nodes":[],"edges":[]}
    df=df.dropna(subset=["caller","receiver"])
    counts=Counter(); edges=Counter()
    for _,r in df.iterrows():
        a=str(r["caller"]); b=str(r["receiver"])
        if a in ("<NA>","nan","None") or b in ("<NA>","nan","None"): continue
        counts[a]+=1; counts[b]+=1; edges[(a,b)]+=1
    nodes=[{"id":k,"label":mask_id(k),"count":v} for k,v in counts.most_common(80)]
    keep={n["id"] for n in nodes}
    links=[{"source":a,"target":b,"weight":v} for (a,b),v in edges.most_common(150) if a in keep and b in keep]
    return {"nodes":nodes,"edges":links}

def mask_id(value):
    s=str(value)
    if len(s)<=4:return "••••"
    return s[:2]+"••••"+s[-2:]

@app.get("/api/analysis/towers")
def towers(user=Depends(current_user)):
    df=records_frame(user)
    if df.empty:return {"towers":[]}
    grouped=df.dropna(subset=["tower_id"]).groupby("tower_id").agg(records=("id","count"),latitude=("latitude","mean"),longitude=("longitude","mean")).reset_index()
    return {"towers":[{"tower_id":str(r.tower_id),"records":int(r.records),
        "latitude":None if pd.isna(r.latitude) else float(r.latitude),
        "longitude":None if pd.isna(r.longitude) else float(r.longitude)} for r in grouped.itertuples(index=False)]}

@app.get("/api/analysis/search")
def search_records(q: str = "", limit: int = 100, user=Depends(current_user)):
    """Search normalized record fields; results are evidence references, not conclusions."""
    q = q.strip().lower()
    if not q: return {"query": q, "results": [], "count": 0}
    limit = max(1, min(limit, 500))
    where, sp = dataset_scope(user)
    glue = where + " AND" if where else " WHERE"
    like = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    with db() as c:
        rows = c.execute("SELECT r.id,r.dataset_id,r.caller,r.receiver,r.timestamp,r.duration,r.tower_id,r.event_type "
            "FROM records r JOIN datasets d ON d.id=r.dataset_id" + glue + """ (lower(coalesce(r.caller,'')) LIKE ? ESCAPE '\\'
            OR lower(coalesce(r.receiver,'')) LIKE ? ESCAPE '\\' OR lower(coalesce(r.tower_id,'')) LIKE ? ESCAPE '\\'
            OR lower(coalesce(r.event_type,'')) LIKE ? ESCAPE '\\' OR lower(coalesce(r.timestamp,'')) LIKE ? ESCAPE '\\')
            ORDER BY r.timestamp DESC LIMIT ?""", tuple(sp + [f"%{like}%"]*5 + [limit])).fetchall()
    return {"query": q, "count": len(rows), "results": [dict(r) for r in rows]}

@app.post("/api/analysis/chat")
def analysis_chat(body: dict, user=Depends(current_user)):
    """Grounded assistant responses based only on currently stored analysis data."""
    question = str(body.get("message", "")).strip()
    if not question: raise HTTPException(400, "Message is required")
    df = records_frame(user)
    if df.empty: answer = "No records are loaded yet. Upload one or more authorized CSV files first."
    else:
        answer = (f"The workspace currently contains {len(df)} records across "
                  f"{df['dataset_id'].nunique()} uploaded datasets and "
                  f"{df['tower_id'].nunique(dropna=True)} distinct tower identifiers. "
                  "I can summarize uploaded data, but I will not infer a person's identity, intent, or guilt. "
                  "Use AI Search to locate specific caller, receiver, tower, event, or timestamp values.")
        if any(k in question.lower() for k in ["unusual", "anomal", "pattern", "suspicious"]):
            pairs = unusual_relationships(user)["relationships"]
            answer += f" Rule-based review identified {len(pairs)} caller–receiver pairs for human review. These are leads, not proof of wrongdoing."
    audit(user["username"], "AI_CHAT", question[:300])
    return {"answer": answer, "grounding": "uploaded_records", "disclaimer": "Descriptive assistance only; validate findings against source evidence."}

@app.get("/api/analysis/relationships")
def unusual_relationships(user=Depends(current_user)):
    df = records_frame(user)
    if df.empty or not {"caller", "receiver"}.issubset(df.columns): return {"relationships": [], "available": False}
    data = df.dropna(subset=["caller", "receiver"]).copy()
    data = data[(data.caller.astype(str) != "<NA>") & (data.receiver.astype(str) != "<NA>")]
    if data.empty: return {"relationships": [], "available": False}
    grouped = data.groupby(["caller", "receiver"], dropna=True).agg(
        interactions=("id", "count"), total_duration=("duration", "sum"),
        first_seen=("timestamp", "min"), last_seen=("timestamp", "max")).reset_index()
    threshold = max(5, int(grouped.interactions.quantile(.95)))
    out=[]
    for r in grouped.sort_values("interactions", ascending=False).head(100).itertuples(index=False):
        reasons=[]
        if int(r.interactions) >= threshold: reasons.append("high interaction frequency")
        if pd.notna(r.total_duration) and r.total_duration <= r.interactions * 10: reasons.append("short average interaction duration")
        if reasons:
            out.append({"caller": str(r.caller), "receiver": str(r.receiver), "interactions": int(r.interactions),
                "total_duration": None if pd.isna(r.total_duration) else float(r.total_duration),
                "first_seen": None if pd.isna(r.first_seen) else str(r.first_seen),
                "last_seen": None if pd.isna(r.last_seen) else str(r.last_seen),
                "reasons": reasons, "assessment": "review_lead_not_proof"})
    return {"relationships": out, "available": True, "threshold": threshold,
            "note": "Heuristic flags require investigator validation and do not establish wrongdoing."}

@app.get("/api/analysis/telecom-intelligence")
def telecom_intelligence(number: str = "", user=Depends(current_user)):
    """Descriptive telecom forensics: communication volumes, timing and number profile."""
    df = records_frame(user)
    if df.empty:
        return {"empty": True, "message": "Upload authorised CDR/tower CSV files first."}
    total = len(df)
    df["duration"] = pd.to_numeric(df["duration"], errors="coerce")
    df["timestamp_parsed"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    valid = df.dropna(subset=["caller", "receiver"]).copy()
    valid = valid[(valid.caller.astype(str) != "<NA>") & (valid.receiver.astype(str) != "<NA>")]

    def top_party(field, limit=10):
        if valid.empty: return []
        g = valid.groupby(field).agg(interactions=("id", "count"), total_duration=("duration", "sum")).reset_index()
        g = g.sort_values(["interactions", "total_duration"], ascending=False).head(limit)
        return [{"identifier": mask_id(r[field]), "interactions": int(r.interactions),
                 "total_duration": None if pd.isna(r.total_duration) else round(float(r.total_duration), 2)}
                for _, r in g.iterrows()]

    hours = df.dropna(subset=["timestamp_parsed"]).timestamp_parsed.dt.hour.value_counts().sort_index()
    weekdays = df.dropna(subset=["timestamp_parsed"]).timestamp_parsed.dt.day_name().value_counts()
    durations = df.duration.dropna()
    buckets = {"0–30 sec": int(((durations >= 0) & (durations <= 30)).sum()),
               "31–120 sec": int(((durations > 30) & (durations <= 120)).sum()),
               "121–600 sec": int(((durations > 120) & (durations <= 600)).sum()),
               "Over 600 sec": int((durations > 600).sum()),
               "Invalid/negative": int((durations < 0).sum())}
    profile = None
    if number.strip():
        n = number.strip()
        subset = valid[(valid.caller.astype(str) == n) | (valid.receiver.astype(str) == n)].copy()
        counterparties = Counter()
        for r in subset.itertuples(index=False):
            other = str(r.receiver) if str(r.caller) == n else str(r.caller)
            if other not in ("<NA>", "nan", "None"): counterparties[other] += 1
        towers = subset.tower_id.dropna().astype(str).value_counts().head(10)
        ts = subset.timestamp_parsed.dropna()
        profile = {"number": mask_id(n), "record_count": int(len(subset)),
                   "as_caller": int((subset.caller.astype(str) == n).sum()),
                   "as_receiver": int((subset.receiver.astype(str) == n).sum()),
                   "total_duration": None if subset.duration.dropna().empty else round(float(subset.duration.sum()), 2),
                   "first_seen": None if ts.empty else ts.min().isoformat(),
                   "last_seen": None if ts.empty else ts.max().isoformat(),
                   "top_counterparties": [{"identifier": mask_id(k), "interactions": int(v)} for k,v in counterparties.most_common(10)],
                   "top_towers": [{"tower_id": k, "records": int(v)} for k,v in towers.items()],
                   "source_record_ids": [int(x) for x in subset.id.head(30).tolist()]}
    audit(user["username"], "TELECOM_INTELLIGENCE", f"number_filter={'provided' if number.strip() else 'none'}; records={total}")
    return {"empty": False, "metrics": {"total_records": total, "valid_party_pairs": int(len(valid)),
            "unique_callers": int(valid.caller.nunique()), "unique_receivers": int(valid.receiver.nunique()),
            "unique_numbers": int(pd.concat([valid.caller, valid.receiver]).nunique()) if not valid.empty else 0,
            "average_duration": None if durations.empty else round(float(durations.mean()), 2),
            "valid_timestamps": int(df.timestamp_parsed.notna().sum())},
            "top_callers": top_party("caller"), "top_receivers": top_party("receiver"),
            "hourly_activity": [{"hour": int(k), "records": int(v)} for k,v in hours.items()],
            "weekday_activity": [{"day": str(k), "records": int(v)} for k,v in weekdays.items()],
            "duration_buckets": [{"bucket": k, "records": v} for k,v in buckets.items()],
            "number_profile": profile,
            "method_note": "Counts and time distributions are descriptive summaries of uploaded records. They do not establish identity, intent, location or wrongdoing."}


@app.get("/api/analysis/relationship-intelligence")
def relationship_intelligence(number: str = "", compare_a: str = "", compare_b: str = "", limit: int = 20, user=Depends(current_user)):
    """Communication relationship intelligence with reciprocal links and shared contacts."""
    df = records_frame(user)
    if df.empty:
        return {"empty": True, "message": "Upload authorised CDR CSV files first."}
    data = df.dropna(subset=["caller", "receiver"]).copy()
    data = data[(data.caller.astype(str) != "<NA>") & (data.receiver.astype(str) != "<NA>")]
    data["caller"] = data.caller.astype(str); data["receiver"] = data.receiver.astype(str)
    if data.empty:
        return {"empty": False, "metrics": {"directed_pairs": 0, "unique_numbers": 0, "reciprocal_pairs": 0}, "top_relationships": [], "number_profile": None, "shared_contacts": []}
    grouped = data.groupby(["caller", "receiver"]).agg(interactions=("id", "count"), total_duration=("duration", "sum"),
        first_seen=("timestamp", "min"), last_seen=("timestamp", "max"), record_ids=("id", lambda x: list(map(int, x.head(10))))).reset_index()
    directed = {(r.caller, r.receiver): r for r in grouped.itertuples(index=False)}
    reciprocal = [(a,b) for (a,b) in directed if a != b and (b,a) in directed and a < b]
    nodes = set(data.caller) | set(data.receiver)
    top = grouped.sort_values("interactions", ascending=False).head(max(1,min(limit,100)))
    top_rows = [{"caller": mask_id(r.caller), "receiver": mask_id(r.receiver), "interactions": int(r.interactions),
        "total_duration": None if pd.isna(r.total_duration) else round(float(r.total_duration),2),
        "first_seen": None if pd.isna(r.first_seen) else str(r.first_seen),
        "last_seen": None if pd.isna(r.last_seen) else str(r.last_seen), "source_record_ids": r.record_ids}
        for r in top.itertuples(index=False)]
    profile = None
    if number.strip():
        n = number.strip()
        subset = data[(data.caller == n) | (data.receiver == n)]
        contacts = Counter()
        for r in subset.itertuples(index=False): contacts[r.receiver if r.caller == n else r.caller] += 1
        profile = {"number": mask_id(n), "interactions": int(len(subset)),
            "unique_contacts": int(len(contacts)),
            "incoming": int((subset.receiver == n).sum()), "outgoing": int((subset.caller == n).sum()),
            "contacts": [{"identifier": mask_id(k), "interactions": int(v)} for k,v in contacts.most_common(20)]}
    shared = []
    if compare_a.strip() and compare_b.strip():
        a,b=compare_a.strip(),compare_b.strip()
        def contacts_for(n):
            sub=data[(data.caller==n)|(data.receiver==n)]
            return set(sub.apply(lambda r: r.receiver if r.caller==n else r.caller,axis=1))
        common=contacts_for(a) & contacts_for(b)
        shared=[{"identifier":mask_id(x), "a_interactions":int(len(data[((data.caller==a)&(data.receiver==x))|((data.receiver==a)&(data.caller==x))])),
                 "b_interactions":int(len(data[((data.caller==b)&(data.receiver==x))|((data.receiver==b)&(data.caller==x))]))} for x in sorted(common)[:100]]
    audit(user["username"], "RELATIONSHIP_INTELLIGENCE", f"number_profile={'yes' if number.strip() else 'no'}; pair_comparison={'yes' if shared or (compare_a.strip() and compare_b.strip()) else 'no'}")
    return {"empty": False, "metrics": {"directed_pairs": int(len(grouped)), "unique_numbers": int(len(nodes)),
            "reciprocal_pairs": int(len(reciprocal)), "reciprocal_pair_percentage": round(len(reciprocal)/max(1,len(grouped))*100,2)},
            "top_relationships": top_rows, "number_profile": profile, "shared_contacts": shared,
            "comparison_performed": bool(compare_a.strip() and compare_b.strip()),
            "method_note": "Relationships represent observed caller/receiver fields only. Shared contacts and reciprocal communication do not establish coordination, identity or wrongdoing."}


@app.get("/api/datasets")
def datasets(user=Depends(current_user)):
    where, params = dataset_scope(user)
    with db() as c: rows=c.execute("SELECT d.* FROM datasets d" + where + " ORDER BY d.uploaded_at DESC", params).fetchall()
    return {"datasets":[dict(r) for r in rows]}

@app.post("/api/cases")
def create_case(body: CaseBody,user=Depends(current_user)):
    if not body.title.strip():raise HTTPException(400,"Case title required")
    cid=str(uuid.uuid4())
    with db() as c:c.execute("INSERT INTO cases VALUES(?,?,?,?,?,?)",(cid,body.title.strip(),body.description,"Open",now(),user["username"]))
    audit(user["username"],"CREATE_CASE",cid)
    return {"id":cid,"title":body.title,"status":"Open"}

@app.get("/api/cases")
def list_cases(user=Depends(current_user)):
    with db() as c:
        rows=c.execute("SELECT * FROM cases ORDER BY created_at DESC").fetchall() if is_admin(user) else \
             c.execute("SELECT * FROM cases WHERE owner=? ORDER BY created_at DESC",(user["username"],)).fetchall()
    return {"cases":[dict(r) for r in rows]}

@app.patch("/api/cases/{case_id}")
def update_case(case_id:str,body:StatusBody,user=Depends(current_user)):
    if body.status not in ["Open","In Review","Closed"]:raise HTTPException(400,"Invalid case status")
    with db() as c:
        get_case(c, case_id, user)
        c.execute("UPDATE cases SET status=? WHERE id=?",(body.status,case_id))
    audit(user["username"],"UPDATE_CASE",f"{case_id}:{body.status}")
    return {"message":"Case updated"}

@app.post("/api/cases/{case_id}/evidence")
async def add_evidence(case_id:str,file:UploadFile=File(...),user=Depends(current_user)):
    content=await file.read()
    if len(content)>MAX_MB*1024*1024:raise HTTPException(413,"Evidence file too large")
    with db() as c:
        get_case(c, case_id, user)
    eid=str(uuid.uuid4()); sha=hashlib.sha256(content).hexdigest()
    path=UPLOAD_DIR/f"evidence_{eid}_{Path(file.filename).name}";path.write_bytes(content)
    with db() as c:
        c.execute("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)",(eid,case_id,Path(file.filename).name,sha,len(content),str(path),now(),user["username"]))
        c.execute("INSERT INTO custody(evidence_id,action,actor,note,event_at) VALUES(?,?,?,?,?)",(eid,"EVIDENCE_ADDED",user["username"],"Initial evidence intake; SHA-256 recorded.",now()))
    audit(user["username"],"ADD_EVIDENCE",eid)
    return {"id":eid,"filename":file.filename,"sha256":sha,"size_bytes":len(content)}

@app.get("/api/cases/{case_id}/evidence")
def case_evidence(case_id:str,user=Depends(current_user)):
    with db() as c:
        get_case(c, case_id, user)
        ev=c.execute("SELECT id,filename,sha256,size_bytes,added_at FROM evidence WHERE case_id=?",(case_id,)).fetchall()
    return {"evidence":[dict(x) for x in ev]}

@app.get("/api/evidence/{evidence_id}/verify")
def verify_evidence(evidence_id:str,user=Depends(current_user)):
    with db() as c:e=get_evidence(c, evidence_id, user)
    p=Path(e["stored_path"])
    actual=hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
    valid=actual==e["sha256"]
    with db() as c:c.execute("INSERT INTO custody(evidence_id,action,actor,note,event_at) VALUES(?,?,?,?,?)",
       (evidence_id,"INTEGRITY_CHECK",user["username"],"Hash matched" if valid else "Hash mismatch or file missing",now()))
    audit(user["username"],"VERIFY_EVIDENCE",evidence_id)
    return {"evidence_id":evidence_id,"valid":valid,"expected_sha256":e["sha256"],"actual_sha256":actual}

@app.get("/api/audit")
def audit_logs(user=Depends(admin_user)):
    with db() as c:rows=c.execute("SELECT actor,action,detail,event_at FROM audit ORDER BY id DESC LIMIT 200").fetchall()
    return {"logs":[dict(x) for x in rows]}

@app.get("/api/reports/export.csv")
def export_csv(user=Depends(current_user)):
    df=records_frame(user)
    if df.empty:raise HTTPException(400,"No records to export")
    keep=["dataset_id","caller","receiver","timestamp","duration","tower_id","latitude","longitude","event_type"]
    output=io.StringIO();df[keep].to_csv(output,index=False)
    audit(user["username"],"EXPORT_CSV")
    return StreamingResponse(iter([output.getvalue()]),media_type="text/csv",
       headers={"Content-Disposition":"attachment; filename=tower_analysis.csv"})

@app.get("/api/reports/export.xlsx")
def export_xlsx(user=Depends(current_user)):
    df=records_frame(user)
    if df.empty:raise HTTPException(400,"No records to export")
    path=BASE/"reports"/"tower_analysis.xlsx";path.parent.mkdir(exist_ok=True)
    with pd.ExcelWriter(path,engine="openpyxl") as writer:
        df.to_excel(writer,index=False,sheet_name="CDR Records")
        pd.DataFrame([{"metric":"Total records","value":len(df)},{"metric":"Unique towers","value":df["tower_id"].nunique()}]).to_excel(writer,index=False,sheet_name="Summary")
    audit(user["username"],"EXPORT_XLSX")
    return FileResponse(path,filename="tower_analysis.xlsx")

@app.get("/api/reports/export.pdf")
def export_pdf(user=Depends(current_user)):
    df=records_frame(user)
    if df.empty:raise HTTPException(400,"No records to export")
    path=BASE/"reports"/"tower_analysis.pdf";path.parent.mkdir(exist_ok=True)
    doc=SimpleDocTemplate(str(path),pagesize=A4)
    styles=getSampleStyleSheet();story=[Paragraph("Tower Dump Analyzer – Analysis Report",styles["Title"]),
        Paragraph(f"Generated: {now()}",styles["Normal"]),Spacer(1,12),
        Paragraph(f"Total records: {len(df)} | Datasets: {df['dataset_id'].nunique()} | Unique towers: {df['tower_id'].nunique()}",styles["Heading2"]),
        Spacer(1,12)]
    top=df["tower_id"].dropna().astype(str).value_counts().head(10)
    data=[["Tower ID","Record count"]]+[[k,str(v)] for k,v in top.items()]
    t=Table(data,repeatRows=1);t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#123E43")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.4,colors.grey),("PADDING",(0,0),(-1,-1),7)]))
    story.append(t);story.append(Spacer(1,12))
    story.append(Paragraph("This report is a descriptive analysis of supplied data. It does not establish identity, intent, or wrongdoing.",styles["Italic"]))
    doc.build(story);audit(user["username"],"EXPORT_PDF")
    return FileResponse(path,filename="tower_analysis.pdf")


# Advanced intelligence endpoints: transparent, source-grounded descriptive analysis.
@app.get("/api/analysis/cross-file")
def cross_file_intelligence(user=Depends(current_user)):
    df=records_frame(user)
    if df.empty or "dataset_id" not in df: return {"datasets":[],"shared_numbers":[],"shared_towers":[]}
    datasets=[]
    for did,g in df.groupby("dataset_id"):
        with db() as c: meta=c.execute("SELECT filename FROM datasets WHERE id=?",(did,)).fetchone()
        datasets.append({"dataset_id":did,"filename":meta["filename"] if meta else str(did),"records":len(g)})
    def shared(field):
        if field not in df: return []
        sets={str(k):set(g[field].dropna().astype(str)) for k,g in df.groupby("dataset_id")}
        vals=defaultdict(list)
        for ds,items in sets.items():
            for value in items: vals[value].append(ds)
        return [{"value":v,"dataset_count":len(ids),"dataset_ids":ids}
                for v,ids in vals.items() if len(ids)>1][:100]
    audit(user["username"],"CROSS_FILE_ANALYSIS",f"{len(datasets)} datasets")
    return {"datasets":datasets,"shared_numbers":shared("caller")+shared("receiver"),
            "shared_towers":shared("tower_id"),
            "note":"Shared values indicate overlap in supplied datasets, not a relationship or attribution."}

@app.get("/api/analysis/timeline")
def investigation_timeline(number: str = "", start: str = "", end: str = "", limit: int = 500, user=Depends(current_user)):
    df=records_frame(user)
    if df.empty:return {"events":[],"count":0}
    df["timestamp"]=pd.to_datetime(df["timestamp"],errors="coerce",utc=True)
    df=df.dropna(subset=["timestamp"])
    if number:
        n=number.strip()
        df=df[(df["caller"].astype(str)==n)|(df["receiver"].astype(str)==n)]
    if start:
        t=pd.to_datetime(start,errors="coerce",utc=True)
        if pd.notna(t): df=df[df.timestamp>=t]
    if end:
        t=pd.to_datetime(end,errors="coerce",utc=True)
        if pd.notna(t): df=df[df.timestamp<=t]
    df=df.sort_values("timestamp").head(max(1,min(limit,2000)))
    events=[]
    for r in df.itertuples(index=False):
        events.append({"record_id":int(r.id),"timestamp":r.timestamp.isoformat(),"caller":r.caller,
            "receiver":r.receiver,"duration":r.duration,"tower_id":r.tower_id,
            "latitude":r.latitude,"longitude":r.longitude,"event_type":r.event_type,
            "dataset_id":r.dataset_id})
    return {"events":events,"count":len(events),"note":"Chronology reflects timestamps in uploaded records; it is not proof of physical presence."}

@app.get("/api/analysis/replay")
def investigation_replay(number: str = "", user=Depends(current_user)):
    result=investigation_timeline(number=number,limit=2000,user=user)
    return {"events":result["events"],"count":result["count"],"mode":"recorded-event-replay",
            "disclaimer":"Replay visualizes supplied event timestamps only. Tower observations are not exact GPS locations."}

@app.post("/api/analysis/natural-search")
def natural_search(body: dict, user=Depends(current_user)):
    q=str(body.get("query","")).strip()
    if not q: raise HTTPException(400,"Enter a search query")
    # Parse common plain-language constraints into safe structured filters.
    number_match=re.search(r'(?:number|caller|receiver)\s*(?:is|=|:)?\s*([+\d][\d -]{5,})',q,re.I)
    number=number_match.group(1).replace(" ","").replace("-","") if number_match else ""
    start=end=""
    dates=re.findall(r'\d{4}-\d{2}-\d{2}',q)
    if len(dates)>0: start=dates[0]+"T00:00:00Z"
    if len(dates)>1: end=dates[1]+"T23:59:59Z"
    elif len(dates)==1: end=dates[0]+"T23:59:59Z"
    if "between" in q.lower() and not dates:
        hours=re.findall(r'(\d{1,2})\s*(?:am|pm)',q,re.I)
        if len(hours)>=2:
            return {"query":q,"events":[],"count":0,"interpretation":"Time-of-day range detected, but a date is required for an unambiguous query. Use the timeline filters."}
    result=investigation_timeline(number=number,start=start,end=end,limit=500,user=user)
    return {"query":q,"events":result["events"],"count":result["count"],
            "interpretation":{"number_filter":number or None,"date_start":start or None,"date_end":end or None},
            "note":"Natural-language parsing is intentionally conservative. Review the interpreted filters before relying on results."}

@app.get("/api/evidence/{evidence_id}/custody")
def evidence_custody(evidence_id: str, user=Depends(current_user)):
    with db() as c:
        get_evidence(c, evidence_id, user)
        rows=c.execute("SELECT action,actor,note,event_at FROM custody WHERE evidence_id=? ORDER BY id",(evidence_id,)).fetchall()
    audit(user["username"],"VIEW_CUSTODY",evidence_id)
    return {"events":[dict(x) for x in rows]}

@app.get("/api/analysis/data-quality")
def data_quality(user=Depends(current_user)):
    df=records_frame(user)
    if df.empty:return {"empty":True,"checks":[]}
    checks=[]
    for field in ["caller","receiver","timestamp","duration","tower_id"]:
        missing=int(df[field].isna().sum()) if field in df else len(df)
        checks.append({"field":field,"missing":missing,"percentage":round(missing/len(df)*100,2)})
    checks.append({"field":"duplicate_rows","missing":int(df.duplicated(subset=["dataset_id","caller","receiver","timestamp","tower_id"]).sum()),"percentage":None})
    checks.append({"field":"invalid_coordinates","missing":int(((pd.to_numeric(df.latitude,errors="coerce")<-90)|(pd.to_numeric(df.latitude,errors="coerce")>90)|(pd.to_numeric(df.longitude,errors="coerce")<-180)|(pd.to_numeric(df.longitude,errors="coerce")>180)).sum()),"percentage":None})
    return {"empty":False,"total_records":len(df),"checks":checks}

@app.get("/api/me")
def me(user=Depends(session_user)):return user


# ---------------------------------------------------------------------------
# Audit integrity
# ---------------------------------------------------------------------------
@app.get("/api/audit/verify")
def audit_verify(user=Depends(admin_user)):
    """Re-computes the audit hash chain. Record `head_hash` externally (e.g. in the case file) to anchor it."""
    result = verify_audit_chain()
    audit(user["username"], "AUDIT_VERIFY", "valid" if result["valid"] else f"BROKEN at {result['first_broken_id']}")
    return result


# ---------------------------------------------------------------------------
# Advanced tower-dump analytics
# ---------------------------------------------------------------------------
def _party_frame(df: pd.DataFrame, party: str) -> pd.DataFrame:
    """Return rows with a single `number` column for the chosen party (caller, receiver or either)."""
    if party not in ("caller", "receiver", "either"): raise HTTPException(400, "party must be caller, receiver or either")
    cols = ["id", "timestamp", "tower_id", "latitude", "longitude"]
    parts = []
    for side in (["caller", "receiver"] if party == "either" else [party]):
        p = df[cols + [side]].rename(columns={side: "number"})
        parts.append(p)
    out = pd.concat(parts, ignore_index=True)
    out = out[out["number"].notna() & ~out["number"].astype(str).isin(["<NA>", "nan", "None", ""])]
    out["ts"] = pd.to_datetime(out["timestamp"], errors="coerce", utc=True)
    return out

@app.get("/api/analysis/common-numbers")
def common_numbers(towers: str, min_towers: int = 2, start: str = "", end: str = "", party: str = "caller",
                   limit: int = 200, user=Depends(current_user)):
    """Core tower-dump question: which numbers appear on several of the listed towers (optionally within a time window)?"""
    wanted = [t.strip() for t in towers.split(",") if t.strip()]
    if len(wanted) < 2: raise HTTPException(400, "Provide at least two tower IDs, comma-separated")
    min_towers = max(2, min(min_towers, len(wanted)))
    df = records_frame(user)
    if df.empty: return {"empty": True, "results": []}
    d = _party_frame(df, party)
    d = d[d["tower_id"].astype(str).isin(wanted)]
    for label, val, op in (("start", start, "ge"), ("end", end, "le")):
        if val:
            t = pd.to_datetime(val, errors="coerce", utc=True)
            if pd.isna(t): raise HTTPException(400, f"Invalid {label} time")
            d = d[d["ts"] >= t] if op == "ge" else d[d["ts"] <= t]
    results = []
    for number, g in d.groupby("number"):
        seen = sorted(g["tower_id"].astype(str).unique())
        if len(seen) >= min_towers:
            results.append({"number": str(number), "towers_seen": seen, "tower_count": len(seen), "records": int(len(g)),
                            "first_seen": None if g["ts"].isna().all() else g["ts"].min().isoformat(),
                            "last_seen": None if g["ts"].isna().all() else g["ts"].max().isoformat()})
    results.sort(key=lambda r: (-r["tower_count"], -r["records"]))
    audit(user["username"], "COMMON_NUMBERS", f"towers={','.join(wanted)[:200]} hits={len(results)}")
    return {"empty": False, "towers": wanted, "party": party, "count": len(results), "results": results[:max(1, min(limit, 1000))],
            "note": "Presence on a tower is not proof of location or involvement; many subscribers share coverage areas. Treat as leads."}

def _haversine_km(lat1, lon1, lat2, lon2):
    r = 6371.0088
    p1, p2 = np.radians(lat1), np.radians(lat2)
    dphi = p2 - p1; dl = np.radians(lon2 - lon1)
    a = np.sin(dphi / 2) ** 2 + np.cos(p1) * np.cos(p2) * np.sin(dl / 2) ** 2
    return 2 * r * np.arcsin(np.sqrt(a))

@app.get("/api/analysis/impossible-travel")
def impossible_travel(max_kmh: float = 250, min_km: float = 2.0, party: str = "caller", limit: int = 100, user=Depends(current_user)):
    """Flag consecutive events of one number at distant towers faster than a plausible speed (data-error or SIM-clone lead)."""
    if max_kmh <= 0: raise HTTPException(400, "max_kmh must be positive")
    df = records_frame(user)
    if df.empty: return {"empty": True, "results": []}
    d = _party_frame(df, party)
    d["lat"] = pd.to_numeric(d["latitude"], errors="coerce"); d["lon"] = pd.to_numeric(d["longitude"], errors="coerce")
    d = d.dropna(subset=["ts", "lat", "lon"])
    d = d[(d.lat.between(-90, 90)) & (d.lon.between(-180, 180))].sort_values(["number", "ts"])
    if d.empty: return {"empty": False, "count": 0, "results": [], "note": "No records with valid timestamps and coordinates."}
    g = d.groupby("number")
    d["p_lat"], d["p_lon"], d["p_ts"], d["p_tower"] = g["lat"].shift(), g["lon"].shift(), g["ts"].shift(), g["tower_id"].shift()
    d = d.dropna(subset=["p_ts"])
    d["km"] = _haversine_km(d["p_lat"].astype(float), d["p_lon"].astype(float), d["lat"], d["lon"])
    d["hours"] = (d["ts"] - d["p_ts"]).dt.total_seconds() / 3600
    d = d[d["km"] >= min_km]
    d["kmh"] = np.where(d["hours"] > 0, d["km"] / d["hours"].where(d["hours"] > 0, 1), np.inf)
    hit = d[d["kmh"] > max_kmh].sort_values("kmh", ascending=False).head(max(1, min(limit, 500)))
    results = [{"number": str(r.number), "from_tower": str(r.p_tower), "to_tower": str(r.tower_id),
                "from_time": r.p_ts.isoformat(), "to_time": r.ts.isoformat(), "distance_km": round(float(r.km), 2),
                "elapsed_minutes": round(float(r.hours) * 60, 1),
                "speed_kmh": None if np.isinf(r.kmh) else round(float(r.kmh), 1),
                "kind": "simultaneous" if r.hours == 0 else "implausible_speed"} for r in hit.itertuples(index=False)]
    audit(user["username"], "IMPOSSIBLE_TRAVEL", f"max_kmh={max_kmh} hits={len(results)}")
    return {"empty": False, "count": len(results), "max_kmh": max_kmh, "min_km": min_km, "results": results,
            "note": "Tower coordinates approximate coverage, not handset position. Clock skew, roaming and data errors can cause false flags; validate against source records."}


# ---------------------------------------------------------------------------
# Dashboard intelligence: heatmap, data-health score, activity feed
# ---------------------------------------------------------------------------
@app.get("/api/analysis/heatmap")
def activity_heatmap(user=Depends(current_user)):
    """Weekday x hour (UTC) record counts, for the activity heatmap."""
    df = records_frame(user)
    matrix = [[0] * 24 for _ in range(7)]
    if df.empty: return {"empty": True, "matrix": matrix, "max": 0}
    ts = pd.to_datetime(df["timestamp"], errors="coerce", utc=True).dropna()
    if ts.empty: return {"empty": True, "matrix": matrix, "max": 0}
    for (dow, hr), n in ts.groupby([ts.dt.dayofweek, ts.dt.hour]).size().items(): matrix[int(dow)][int(hr)] = int(n)
    total = sum(map(sum, matrix)); peak = max(((matrix[d][h], d, h) for d in range(7) for h in range(24)))
    night = sum(matrix[d][h] for d in range(7) for h in list(range(0, 6)) + [22, 23])
    return {"empty": False, "matrix": matrix, "max": peak[0], "total": total,
            "peak": {"count": peak[0], "weekday": peak[1], "hour": peak[2]},
            "night_share_pct": round(night / total * 100, 1) if total else 0,
            "note": "Descriptive distribution of record timestamps (UTC); not an indicator of intent."}

@app.get("/api/analysis/health-score")
def health_score(user=Depends(current_user)):
    """Composite 0-100 data-readiness score with a transparent breakdown."""
    df = records_frame(user)
    if df.empty: return {"empty": True, "score": 0, "components": []}
    n = len(df)
    def present(col):
        if col not in df: return 0.0
        s = df[col]; return float((s.notna() & ~s.astype(str).isin(["<NA>", "nan", "None", ""])).sum()) / n
    lat = pd.to_numeric(df["latitude"], errors="coerce"); lon = pd.to_numeric(df["longitude"], errors="coerce")
    coords = float((lat.between(-90, 90) & lon.between(-180, 180)).sum()) / n
    ts_ok = float(pd.to_datetime(df["timestamp"], errors="coerce", utc=True).notna().sum()) / n
    dup = float(df.duplicated(subset=["dataset_id", "caller", "receiver", "timestamp", "tower_id"]).sum()) / n
    where, params = dataset_scope(user)
    with db() as c:
        rej = c.execute("SELECT COALESCE(SUM(d.rejected_rows),0) n FROM datasets d" + where, params).fetchone()["n"]
    clean_import = n / (n + rej) if (n + rej) else 1.0
    comps = [("Valid timestamps", ts_ok, .25), ("Caller present", present("caller"), .15), ("Receiver present", present("receiver"), .15),
             ("Tower ID present", present("tower_id"), .15), ("Valid coordinates", coords, .10),
             ("Unique records", 1 - dup, .10), ("Clean import", clean_import, .10)]
    score = round(sum(v * w for _, v, w in comps) * 100)
    return {"empty": False, "score": score, "records": n,
            "components": [{"label": l, "pct": round(v * 100, 1), "weight": w} for l, v, w in comps],
            "grade": "Excellent" if score >= 90 else "Good" if score >= 75 else "Needs review" if score >= 55 else "Poor"}

@app.get("/api/activity")
def recent_activity(limit: int = 12, user=Depends(current_user)):
    limit = max(1, min(limit, 50))
    with db() as c:
        if is_admin(user): rows = c.execute("SELECT actor,action,detail,event_at FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        else: rows = c.execute("SELECT actor,action,detail,event_at FROM audit WHERE actor=? ORDER BY id DESC LIMIT ?", (user["username"], limit)).fetchall()
    return {"events": [dict(r) for r in rows]}


# ---------------------------------------------------------------------------
# Case notes and case report
# ---------------------------------------------------------------------------
@app.post("/api/cases/{case_id}/notes")
def add_note(case_id: str, body: NoteBody, user=Depends(current_user)):
    text = body.body.strip()
    if not text: raise HTTPException(400, "Note text required")
    if len(text) > 2000: raise HTTPException(400, "Note is limited to 2000 characters")
    nid = str(uuid.uuid4())
    with db() as c:
        get_case(c, case_id, user)
        c.execute("INSERT INTO case_notes VALUES(?,?,?,?,?)", (nid, case_id, user["username"], text, now()))
    audit(user["username"], "ADD_NOTE", f"{case_id}:{nid}")
    return {"id": nid}

@app.get("/api/cases/{case_id}/notes")
def list_notes(case_id: str, user=Depends(current_user)):
    with db() as c:
        get_case(c, case_id, user)
        rows = c.execute("SELECT id,author,body,created_at FROM case_notes WHERE case_id=? ORDER BY created_at DESC", (case_id,)).fetchall()
    return {"notes": [dict(r) for r in rows]}

@app.get("/api/cases/{case_id}/report.pdf")
def case_report(case_id: str, user=Depends(current_user)):
    """Case summary with dataset/evidence SHA-256 values, notes and the audit-chain head for later verification."""
    with db() as c:
        case = get_case(c, case_id, user)
        ds = c.execute("SELECT filename,sha256,rows_count,rejected_rows,uploaded_at FROM datasets WHERE case_id=?", (case_id,)).fetchall()
        ev = c.execute("SELECT filename,sha256,size_bytes,added_at FROM evidence WHERE case_id=?", (case_id,)).fetchall()
        notes = c.execute("SELECT author,body,created_at FROM case_notes WHERE case_id=? ORDER BY created_at", (case_id,)).fetchall()
    chain = verify_audit_chain()
    buf = io.BytesIO(); st = getSampleStyleSheet()
    esc_ = lambda t: str(t or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    story = [Paragraph(f"Case report: {esc_(case['title'])}", st["Title"]),
             Paragraph(f"Status: {esc_(case['status'])} &nbsp;|&nbsp; Owner: {esc_(case['owner'])} &nbsp;|&nbsp; Created: {esc_(case['created_at'])}", st["Normal"]),
             Paragraph(esc_(case["description"]), st["Normal"]), Spacer(1, 10),
             Paragraph(f"Generated {now()} by {esc_(user['username'])}", st["Italic"]), Spacer(1, 12)]
    def table(title, head, rows_):
        story.append(Paragraph(title, st["Heading2"]))
        if not rows_: story.append(Paragraph("None recorded.", st["Normal"])); return
        data = [head] + [[Paragraph(esc_(x), st["BodyText"]) for x in r] for r in rows_]
        t = Table(data, repeatRows=1, colWidths=None)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2b2f8f")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                               ("GRID", (0, 0), (-1, -1), .3, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTSIZE", (0, 0), (-1, -1), 7)]))
        story.extend([t, Spacer(1, 8)])
    table("Datasets", ["File", "SHA-256", "Rows", "Rejected rows", "Imported"], [[r["filename"], r["sha256"], r["rows_count"], r["rejected_rows"], r["uploaded_at"]] for r in ds])
    table("Evidence", ["File", "SHA-256", "Bytes", "Added"], [[r["filename"], r["sha256"], r["size_bytes"], r["added_at"]] for r in ev])
    table("Analyst notes", ["Author", "Note", "Time"], [[r["author"], r["body"], r["created_at"]] for r in notes])
    story += [Paragraph("Integrity anchor", st["Heading2"]),
              Paragraph(f"Audit chain valid: {chain['valid']} ({chain['entries']} entries)<br/>Head hash: {esc_(chain['head_hash'])}", st["Normal"]), Spacer(1, 8),
              Paragraph("Descriptive summary for authorized review. Findings are leads for human validation and do not establish wrongdoing.", st["Italic"])]
    SimpleDocTemplate(buf, pagesize=A4, title="Case report").build(story)
    audit(user["username"], "CASE_REPORT", case_id)
    return StreamingResponse(iter([buf.getvalue()]), media_type="application/pdf",
                             headers={"Content-Disposition": f"attachment; filename=case_{case_id[:8]}_report.pdf"})


# ==========================================================================
# MOBILE LOCATION INTELLIGENCE (v2.3)
# Consent-based GPS sharing + CDR tower analysis of authorized uploaded records.
# A mobile number alone can NOT reveal a live GPS position. GPS is only stored
# after the recipient opens a one-time link, explicitly consents, and the
# browser grants location permission. Tower results are approximate areas.
# ==========================================================================
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
LOC_MIN_MINUTES, LOC_MAX_MINUTES = 5, 1440

def init_location_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS location_requests(
            id TEXT PRIMARY KEY, token_hash TEXT UNIQUE, mobile TEXT, mobile_masked TEXT, purpose TEXT,
            owner TEXT, status TEXT, created_at TEXT, expires_at TEXT, opened_at TEXT, consent_at TEXT,
            ended_at TEXT, case_id TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS location_points(
            id INTEGER PRIMARY KEY, request_id TEXT, latitude REAL, longitude REAL, accuracy_m REAL, captured_at TEXT)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_locpts_req ON location_points(request_id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_locreq_owner ON location_requests(owner)")
init_location_db()

def normalize_mobile(raw: str):
    """Return (ok, normalized, reason). Accepts +, spaces, dashes and brackets; 7-15 digits (E.164 length)."""
    s = (raw or "").strip()
    if not s: return False, "", "Enter a mobile number"
    if re.search(r"[^\d+\s\-().]", s): return False, "", "Only digits, +, spaces, dashes and brackets are allowed"
    plus = s.startswith("+")
    digits = re.sub(r"\D", "", s)
    if s.count("+") > 1 or ("+" in s and not plus): return False, "", "'+' is only allowed at the start"
    if len(digits) < 7 or len(digits) > 15: return False, "", "A mobile number must have 7 to 15 digits"
    if len(set(digits)) == 1: return False, "", "Number looks invalid"
    return True, ("+" if plus else "") + digits, "Valid format"

def _mask_mobile(n: str):
    d = re.sub(r"\D", "", n)
    return ("+" if n.startswith("+") else "") + d[:2] + "•" * max(0, len(d) - 5) + d[-3:]

def _loc_status(row):
    st = row["status"]
    if st in ("pending", "opened", "consented"):
        try:
            if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc): return "expired"
        except Exception: return "expired"
    return st

def _loc_row_visible(c, rid, user):
    row = c.execute("SELECT * FROM location_requests WHERE id=?", (rid,)).fetchone()
    if not row or (not is_admin(user) and row["owner"] != user["username"]):
        raise HTTPException(404, "Request not found")
    return row

def _auto_public_base(request: Request) -> str:
    """Pick the public base URL automatically when PUBLIC_BASE_URL is not set.
    1) If the app was opened through a public host (e.g. the tunnel address), use that host over https.
    2) Else ask a locally running cloudflared quick tunnel for its public hostname.
    3) Else fall back to the plain request address (local only)."""
    req_base = str(request.base_url).rstrip("/")
    host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
    hn = host.split(":")[0].lower()
    if hn and "." in hn and hn not in ("localhost", "127.0.0.1", "::1") and not hn.endswith((".local", ".lan", ".home", ".internal")) and not re.match(r"^(\d{1,3}\.){3}\d{1,3}$", hn):
        return f"https://{host}"
    try:
        import urllib.request, json as _json
        for port in range(20241, 20246):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/quicktunnel", timeout=1.5) as r:
                    h = (_json.loads(r.read().decode()) or {}).get("hostname", "")
                    if h: return f"https://{h}"
            except Exception:
                continue
    except Exception:
        pass
    return req_base

def _is_local_base(base: str) -> bool:
    from urllib.parse import urlparse
    host = (urlparse(base).hostname or "").lower()
    local = host in ("localhost", "127.0.0.1", "::1") or host.endswith((".local", ".lan", ".home", ".internal")) or (bool(host) and "." not in host and ":" not in host)
    try:
        import ipaddress
        local = local or (bool(host) and not ipaddress.ip_address(host).is_global)
    except ValueError:
        pass
    return local

class LocationRequestBody(BaseModel):
    mobile: str
    purpose: str = ""
    expires_minutes: int = 30
    case_id: Optional[str] = None

class ShareConsentBody(BaseModel):
    accept: bool

class SharePointBody(BaseModel):
    latitude: float
    longitude: float
    accuracy: Optional[float] = None

@app.get("/api/location/validate")
def location_validate(number: str = "", user=Depends(current_user)):
    ok, norm, reason = normalize_mobile(number)
    return {"valid": ok, "normalized": norm, "masked": _mask_mobile(norm) if ok else "", "message": reason,
            "digits": len(re.sub(r"\D", "", norm))}

@app.get("/api/location/public-base")
def location_public_base(request: Request, user=Depends(current_user)):
    from urllib.parse import urlparse
    base = PUBLIC_BASE_URL or _auto_public_base(request)
    return {"base": base, "public": (not _is_local_base(base)) and urlparse(base).scheme == "https",
            "source": "env" if PUBLIC_BASE_URL else "auto"}

@app.post("/api/location/requests")
def location_create(body: LocationRequestBody, request: Request, user=Depends(current_user)):
    ok, norm, reason = normalize_mobile(body.mobile)
    if not ok: raise HTTPException(400, reason)
    minutes = max(LOC_MIN_MINUTES, min(int(body.expires_minutes), LOC_MAX_MINUTES))
    purpose = (body.purpose or "").strip()[:200]
    if len(purpose) < 3: raise HTTPException(400, "State the lawful purpose of this request (3+ characters)")
    if body.case_id:
        with db() as c: get_case(c, body.case_id, user)
    token = secrets.token_urlsafe(32)
    rid = str(uuid.uuid4())
    created = datetime.now(timezone.utc)
    expires = created.timestamp() + minutes * 60
    expires_iso = datetime.fromtimestamp(expires, timezone.utc).isoformat()
    with db() as c:
        c.execute("INSERT INTO location_requests(id,token_hash,mobile,mobile_masked,purpose,owner,status,created_at,expires_at,case_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (rid, hashlib.sha256(token.encode()).hexdigest(), norm, _mask_mobile(norm), purpose, user["username"], "pending", created.isoformat(), expires_iso, body.case_id))
    # PUBLIC_BASE_URL is authoritative for deployments behind tunnels/reverse proxies.
    # Otherwise use the externally visible request URL, honoring proxy headers only
    # when the deployment's ASGI server is configured to trust its proxy.
    base = PUBLIC_BASE_URL or _auto_public_base(request)
    base = base.rstrip("/")
    link = f"{base}/share/{token}"
    from urllib.parse import urlparse
    parsed_base = urlparse(base)
    host = (parsed_base.hostname or "").lower()
    local_host = _is_local_base(base)
    link_warning = "This link only works on this computer. Start the app with:  python run_public.py   (or set PUBLIC_BASE_URL in .env), then generate a new link." if local_host else ("Use a publicly reachable HTTPS URL so the recipient's browser can open the consent page and request GPS permission." if parsed_base.scheme != "https" else "")
    from urllib.parse import quote
    msg = f"Please review and, only if you agree, share your location using this secure one-time link (expires in {minutes} min): {link}"
    wa_number = re.sub(r"\D", "", norm)
    audit(user["username"], "location.request.create", f"id={rid} to={_mask_mobile(norm)} minutes={minutes}")
    return {"id": rid, "link": link, "expires_at": expires_iso, "expires_minutes": minutes, "mobile_masked": _mask_mobile(norm),
            "whatsapp_url": f"https://wa.me/{wa_number}?text={quote(msg)}",
            "note": "The link is shown only once. Share it with the recipient; GPS is collected only after they consent.",
            "https_warning": (parsed_base.scheme != "https" and not local_host),
            "public": (not local_host) and parsed_base.scheme == "https",
            "sms_url": _extras.sms_url(norm, msg),
            "qr_svg": _extras.qr_svg(link) if ((not local_host) and parsed_base.scheme == "https") else None,
            "case_id": body.case_id,
            "link_warning": link_warning}

@app.get("/api/location/requests")
def location_list(limit: int = 100, user=Depends(current_user)):
    limit = max(1, min(limit, 500))
    with db() as c:
        if is_admin(user):
            rows = c.execute("SELECT * FROM location_requests ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        else:
            rows = c.execute("SELECT * FROM location_requests WHERE owner=? ORDER BY created_at DESC LIMIT ?", (user["username"], limit)).fetchall()
        out = []
        for r in rows:
            last = c.execute("SELECT latitude,longitude,accuracy_m,captured_at FROM location_points WHERE request_id=? ORDER BY id DESC LIMIT 1", (r["id"],)).fetchone()
            n = c.execute("SELECT COUNT(*) n FROM location_points WHERE request_id=?", (r["id"],)).fetchone()["n"]
            ctitle = None
            if r["case_id"]:
                _cr = c.execute("SELECT title FROM cases WHERE id=?", (r["case_id"],)).fetchone()
                ctitle = _cr["title"] if _cr else None
            out.append({"id": r["id"], "case_id": r["case_id"], "case_title": ctitle, "mobile_masked": r["mobile_masked"], "purpose": r["purpose"], "owner": r["owner"],
                        "status": _loc_status(r), "created_at": r["created_at"], "expires_at": r["expires_at"],
                        "consent_at": r["consent_at"], "points": n, "last_point": dict(last) if last else None})
    return {"requests": out, "count": len(out)}

@app.post("/api/location/requests/{rid}/revoke")
def location_revoke(rid: str, user=Depends(current_user)):
    with db() as c:
        r = _loc_row_visible(c, rid, user)
        c.execute("UPDATE location_requests SET status='revoked', ended_at=? WHERE id=? AND status IN ('pending','opened','consented')", (now(), rid))
    audit(user["username"], "location.request.revoke", f"id={rid}")
    return {"id": rid, "status": "revoked"}

@app.get("/api/location/points")
def location_points(request_id: str = "", limit: int = 500, user=Depends(current_user)):
    limit = max(1, min(limit, 2000))
    q = ("SELECT p.id,p.request_id,p.latitude,p.longitude,p.accuracy_m,p.captured_at,r.mobile_masked,r.purpose "
         "FROM location_points p JOIN location_requests r ON r.id=p.request_id")
    where, params = [], []
    if not is_admin(user): where.append("r.owner=?"); params.append(user["username"])
    if request_id: where.append("p.request_id=?"); params.append(request_id)
    if where: q += " WHERE " + " AND ".join(where)
    q += " ORDER BY p.id DESC LIMIT ?"; params.append(limit)
    with db() as c: rows = c.execute(q, params).fetchall()
    point_rows = []
    for r in rows:
        item = dict(r)
        item["google_maps_url"] = f"https://www.google.com/maps?q={item['latitude']},{item['longitude']}"
        point_rows.append(item)
    return {"points": point_rows, "count": len(point_rows),
            "note": "Consented GPS only. Accuracy is the device-reported radius in metres."}

@app.get("/api/location/cdr-search")
def location_cdr_search(number: str = "", limit: int = 200, user=Depends(current_user)):
    ok, norm, reason = normalize_mobile(number)
    if not ok: raise HTTPException(400, reason)
    digits = re.sub(r"\D", "", norm)
    tail = digits[-10:] if len(digits) > 10 else digits          # match with or without country code
    like = "%" + tail
    limit = max(1, min(limit, 1000))
    where, sp = dataset_scope(user)
    glue = where + " AND" if where else " WHERE"
    with db() as c:
        rows = c.execute("SELECT r.id,r.dataset_id,r.caller,r.receiver,r.timestamp,r.duration,r.tower_id,r.latitude,r.longitude,r.event_type "
                         "FROM records r JOIN datasets d ON d.id=r.dataset_id" + glue +
                         " (replace(replace(coalesce(r.caller,''),'+',''),' ','') LIKE ? OR replace(replace(coalesce(r.receiver,''),'+',''),' ','') LIKE ?) "
                         "ORDER BY r.timestamp DESC LIMIT ?", tuple(sp + [like, like, limit])).fetchall()
    recs = [dict(r) for r in rows]
    towers_map = {}
    for r in recs:
        tid = r["tower_id"]
        if not tid or tid == "<NA>": continue
        t = towers_map.setdefault(tid, {"tower_id": tid, "records": 0, "first_seen": r["timestamp"], "last_seen": r["timestamp"],
                                        "latitude": r["latitude"], "longitude": r["longitude"]})
        t["records"] += 1
        if r["timestamp"]:
            if not t["first_seen"] or r["timestamp"] < t["first_seen"]: t["first_seen"] = r["timestamp"]
            if not t["last_seen"] or r["timestamp"] > t["last_seen"]: t["last_seen"] = r["timestamp"]
        if t["latitude"] is None and r["latitude"] is not None: t["latitude"], t["longitude"] = r["latitude"], r["longitude"]
    towers = sorted(towers_map.values(), key=lambda t: -t["records"])
    audit(user["username"], "location.cdr.search", f"number={_mask_mobile(norm)} matches={len(recs)}")
    return {"number": _mask_mobile(norm), "matches": len(recs), "records": recs[:100], "towers": towers,
            "with_coordinates": sum(1 for t in towers if t["latitude"] is not None),
            "note": "Tower records give an approximate coverage area from authorized uploaded data. They are not exact GPS."}

# ---- Public recipient endpoints (no login; protected by an unguessable, expiring, hashed token)
_SHARE_HITS: dict = {}
def _share_rate_limit(request: Request):
    k = request.client.host if request.client else "-"
    t = time.time()
    hits = [h for h in _SHARE_HITS.get(k, []) if t - h < 60]
    if len(hits) >= 120: raise HTTPException(429, "Too many requests. Please wait a minute.")
    hits.append(t); _SHARE_HITS[k] = hits

def _share_row(c, token: str):
    row = c.execute("SELECT * FROM location_requests WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
    if not row: raise HTTPException(404, "This link is not valid")
    return row

@app.get("/share/{token}", response_class=HTMLResponse)
def share_page(token: str):
    return (FRONTEND / "share.html").read_text(encoding="utf-8")

@app.get("/api/share/{token}")
def share_info(token: str, request: Request):
    _share_rate_limit(request)
    with db() as c:
        row = _share_row(c, token)
        st = _loc_status(row)
        if st == "pending": c.execute("UPDATE location_requests SET status='opened', opened_at=? WHERE id=?", (now(), row["id"])); st = "opened"
    return {"status": st, "requested_by": row["owner"], "purpose": row["purpose"], "expires_at": row["expires_at"]}

@app.post("/api/share/{token}/consent")
def share_consent(token: str, body: ShareConsentBody, request: Request):
    _share_rate_limit(request)
    with db() as c:
        row = _share_row(c, token); st = _loc_status(row)
        if st not in ("pending", "opened", "consented"): raise HTTPException(410, f"This request is {st}")
        if body.accept:
            c.execute("UPDATE location_requests SET status='consented', consent_at=? WHERE id=?", (now(), row["id"]))
        else:
            c.execute("UPDATE location_requests SET status='declined', ended_at=? WHERE id=?", (now(), row["id"]))
    audit("recipient", "location.consent." + ("granted" if body.accept else "declined"), f"id={row['id']}")
    return {"status": "consented" if body.accept else "declined"}

@app.post("/api/share/{token}/location")
def share_location(token: str, body: SharePointBody, request: Request):
    _share_rate_limit(request)
    if not (-90 <= body.latitude <= 90 and -180 <= body.longitude <= 180): raise HTTPException(400, "Invalid coordinates")
    acc = None if body.accuracy is None else max(0.0, min(float(body.accuracy), 100000.0))
    with db() as c:
        row = _share_row(c, token); st = _loc_status(row)
        if st != "consented": raise HTTPException(403, "Consent has not been given or the request is no longer active")
        n = c.execute("SELECT COUNT(*) n FROM location_points WHERE request_id=?", (row["id"],)).fetchone()["n"]
        if n >= 500: raise HTTPException(429, "Maximum number of location updates reached")
        c.execute("INSERT INTO location_points(request_id,latitude,longitude,accuracy_m,captured_at) VALUES(?,?,?,?,?)",
                  (row["id"], round(body.latitude, 6), round(body.longitude, 6), acc, now()))
    if n == 0: audit("recipient", "location.point.first", f"id={row['id']}")
    return {"stored": True}

@app.post("/api/share/{token}/stop")
def share_stop(token: str, request: Request):
    _share_rate_limit(request)
    with db() as c:
        row = _share_row(c, token)
        c.execute("UPDATE location_requests SET status='stopped', ended_at=? WHERE id=? AND status IN ('pending','opened','consented')", (now(), row["id"]))
    audit("recipient", "location.share.stopped", f"id={row['id']}")
    return {"status": "stopped"}


# ==========================================================================
# v2.7 extras: QR/SMS helpers, purpose templates, case location reports,
# daily backups and health details (see backend/app/extras.py)
# ==========================================================================
import sys as _sys  # noqa: E402
from . import extras as _extras  # noqa: E402
_extras.install(app, _sys.modules[__name__])
from . import forensics as _forensics  # noqa: E402
_forensics.install(app, _sys.modules[__name__])
