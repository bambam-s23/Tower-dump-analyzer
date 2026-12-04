# Tower Dump Analyzer – Advanced +++ Edition

A locally runnable FastAPI application for **authorized, privacy-conscious CDR and tower-data review**. Includes multi-CSV ingestion (1–23 files), cross-file descriptive analytics, advanced telecom forensic summaries, communication relationship intelligence, explainable statistical observations, supplied-coordinate mapping, masked relationship graph, investigation cases, SHA-256 evidence integrity checks, audit events and PDF/Excel/CSV exports.

## 1. Requirements
- Windows 10/11, PowerShell and Python 3.11 or 3.12 recommended.
- Internet connection for CDN-hosted Chart.js, Leaflet, Cytoscape.js and map tiles. Core API and file processing run locally.
- Use synthetic data or records you are legally authorized to process.

## 2. Quick start (PowerShell)
```powershell
cd C:\vs.code
# If extracting the ZIP, enter the extracted tower-dump-analyzer-advanced-platform folder:
cd .\tower-dump-analyzer-advanced-platform
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\run.ps1
```
Then open **http://127.0.0.1:8000**.

Alternative manual setup:
```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
New-Item -ItemType Directory -Force data,storage\uploads,reports
python -m uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```
If PowerShell blocks script activation, use `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, or run `.venv\Scripts\python.exe` directly.

## 3. First login
Default local-development login: **username `admin` / password `password`**. The default password is intentionally marked for mandatory change at first sign-in. Change it immediately; do not deploy or expose this default credential. You can override the bootstrap password with `ADMIN_PASSWORD` in `.env`. Password changes require 12+ characters and at least 3 of 4 character classes. On first sign-in, each user must create a personal 5-digit PIN; subsequent sign-ins require both password and PIN. Change the PIN from the **Change 5-digit PIN** control in the sidebar. PINs are salted and PBKDF2-hashed in the user database, never stored in plain text. Create analyst accounts via `POST /api/admin/users` (Swagger UI at `/docs`); self-registration is off unless `ALLOW_REGISTRATION=true`.

## 4. Test with sample data
Open a second PowerShell terminal in the project folder:
```powershell
.\.venv\Scripts\python.exe scripts\generate_sample_data.py
```
In the web app, open **Data Import Center**, choose both files from `data\sample`, and click **Upload & analyze**.

## 5. Supported column aliases
- Caller: `caller`, `calling_number`, `a_party`, `msisdn_a`, `from`
- Receiver: `receiver`, `called_number`, `b_party`, `msisdn_b`, `to`
- Timestamp: `timestamp`, `datetime`, `call_datetime`, `date_time`, `start_time`, `event_time`, `date`
- Duration: `duration`, `duration_seconds`, `call_duration`, `seconds`
- Tower: `tower_id`, `cell_id`, `cellid`, `cgi`, `site_id`
- Coordinates: `latitude`/`lat`, `longitude`/`lon`/`lng`
- Event type: `event_type`, `call_type`, `type`, `direction`, `event`

Unknown columns are retained in raw row JSON in the database; normalized analysis fields are nullable. Timestamp parsing is UTC-normalized. Geographic display requires valid latitude and longitude supplied by the dataset.

## 6. Main routes
- `GET /api/health`
- `POST /api/auth/login`, `POST /api/auth/register`
- `POST /api/upload` (1–23 CSV files)
- `GET /api/dashboard`, `/api/analysis/overview`, `/api/analysis/ai`
- `GET /api/analysis/network`, `/api/analysis/towers`, `/api/analysis/search`, `/api/analysis/relationships`, `/api/analysis/telecom-intelligence`, `/api/analysis/relationship-intelligence`; `POST /api/analysis/chat`
- `POST /api/cases`, `GET /api/cases`, `PATCH /api/cases/{case_id}`
- `POST /api/cases/{case_id}/evidence`
- `GET /api/evidence/{evidence_id}/verify`
- `GET /api/reports/export.pdf`, `.xlsx`, `.csv`
- `GET /api/audit`, `GET /api/audit/verify` (admin role; verifies the hash-chained audit log)
- `POST /api/auth/change-password`, `POST /api/auth/set-pin`; `GET/POST /api/admin/users`, `PATCH /api/admin/users/{username}` (admin)
- `GET /api/analysis/common-numbers?towers=T1,T2[&start=&end=&party=]` – numbers present on several towers
- `GET /api/analysis/impossible-travel?max_kmh=250` – implausible movement between towers
- Any analysis/dashboard/export route accepts `?case_id=` to restrict to one case's datasets; `POST /api/upload` accepts a `case_id` form field

Interactive API docs: **http://127.0.0.1:8000/docs**

## 7. Current implementation boundaries
- AI Intelligence currently means transparent statistical/rule-based checks (IQR duration outliers, top tower volume, timestamp quality, possible duplicate rows). It does not claim to identify criminals or predict intent.
- Network graph masks displayed identifiers but the source database stores raw identifiers for authorized analysis. Restrict filesystem/database access and apply retention policies.
- Tower mapping plots only supplied coordinates. It does not perform cell-site triangulation, live tracking or subscriber identification.
- Evidence integrity uses SHA-256 and logs intake/verification events. This is a local starter implementation, not a certified forensic evidence vault or immutable ledger.
- Account registration creates analyst accounts. The bootstrap admin is pre-created. Audit viewing is admin-only.
- This edition is a functional foundation, not a production-ready telecom lawful-intercept platform. Before organizational deployment, add HTTPS, stronger secret management, CSRF protections for browser sessions, rate limiting, database migrations, encrypted storage, granular case-level authorization, backup/restore testing and independent security review.

## 8. Troubleshooting
**`No module named uvicorn`**: activate `.venv`, then `pip install -r requirements.txt`.

**Port 8000 already in use**:
```powershell
python -m uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8010
```
Then open `http://127.0.0.1:8010`.

**PowerShell says run.ps1 is not digitally signed**:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\run.ps1
```

**Dashboard does not load charts/maps**: check internet access because visualization libraries and map tiles use CDN endpoints. The FastAPI backend remains local.

**Reset local database**: stop the server, back up any required evidence, then remove `data\tower_dump.db`. This also removes local user, case and analysis metadata; it does not automatically remove stored upload files.


## Game-inspired dashboard theme

The Command Center has been redesigned with a dark blue fantasy/adventure-inspired visual theme and lightweight CSS motion.

Frontend files changed:
- `frontend/index.html` — new hero scene, mission cards and analyst route map.
- `frontend/static/style.css` — colors, responsive layout, glowing scene elements and animations.
- `frontend/static/app.js` — scroll reveal animation using IntersectionObserver.

The existing backend APIs, authentication, upload flow, charts, map, network graph and report actions are preserved. The hero illustration is built with CSS shapes, so no large background image is required.


## Update notes (November 2026)
- CSV batch upload now accepts 1–23 files. The upload screen supports adding files in multiple selections, duplicate selection prevention, individual removal and Clear all.
- AI workspace now exposes AI Chat, AI Search and AI Investigation panels. Chat responses are deterministic and grounded in the loaded dataset; this is not an external LLM connection.
- Relationship review endpoint summarizes caller/receiver interaction frequency, duration and first/last timestamps. Heuristic flags are leads for human review only, not proof of wrongdoing.
- UML Use Case Diagram functionality is intentionally not included.
- Existing sample uploads, local database, `.env` secrets and virtual environment are excluded from this clean source ZIP. The app creates local storage/database on first run.

## Important limitations before multi-user deployment
This is a local development build. Do not expose it to a network or use it for real investigations without a security review. The current data tables and several analysis queries are workspace-wide rather than fully isolated by account; implement and test strict per-user/case authorization before enabling multiple real users. Browser token storage is also a development convenience, not a hardened production session design. The profile editing, password reset, login rate limiting, CSRF protection and administrator user-management workflows are not fully implemented in this build.


## Advanced platform upgrade (2026-11-25)

This build extends the existing application with usable investigation workflows while keeping the analysis descriptive and grounded in uploaded records.

### Added in this upgrade
- **Investigation Replay:** chronological event sequence, optional exact number filter, play/pause, scrubber and selectable event rows.
- **Cross-file intelligence:** compare uploaded datasets for repeated caller/receiver values and tower IDs.
- **Data quality checks:** missing caller/receiver/timestamp/duration/tower fields, duplicate event rows and out-of-range coordinates.
- **Natural-language search (conservative parser):** extracts an exact number filter and ISO date range where supplied; displays interpreted filters alongside results.
- **Timeline API:** timestamp-sorted event records with optional number and date filters.
- **Evidence custody view:** review recorded evidence intake and integrity-check events.
- **Login form fix:** prevent the browser's default form navigation during sign-in.
- Existing SHA-256 evidence intake/verification, cases, network graph, tower map, anomaly heuristics, CSV/XLSX/PDF export and audit log are retained.

### Run on Windows PowerShell
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\run.ps1
```
Or:
```powershell
python -m pip install -r requirements.txt
python run.py
```
Open the local URL printed by the launcher. First-run account: `admin` / `ChangeMe123!`. Change this password before any shared use. Use only synthetic or lawfully obtained records for testing.

### Important implementation boundaries
The upgrade scope covers all ten requested areas, but this ZIP is an incremental, locally runnable implementation—not a claim that every enterprise feature is complete. The following still require a dedicated subsequent build and security review:
- TOTP/email/SMS two-factor authentication, granular case-level permissions and reviewer workflow.
- True multi-user collaboration, case assignment/notifications, encrypted-at-rest storage, backup/restore UI and configurable retention/deletion.
- XLSX/JSON import, saved searches, configurable alert rules and external API connectors.
- Advanced statistical/ML anomaly models and fully featured graph expansion/second-degree comparison.
- Geographic coverage modelling and map export; maps only plot coordinates present in source data.
- Full forensic PDF sections (methodology, notes, custody appendix, limitations and case-specific findings).

### Forensic and privacy safeguards
- A tower/cell observation is an observation associated with a network record; it is not an exact GPS position and does not prove a person's physical presence.
- Flags are descriptive review leads, not proof of identity, intent, or wrongdoing.
- Uploaded evidence is stored separately and its SHA-256 is checked on demand. Preserve original source files and follow your organization's evidence-handling policy.
- The local development secret and default administrator password must be changed before deployment. Do not expose this development server to the public internet.


### National forensic analysis additions (November 2026)
- **Advanced Telecom Forensic Analysis:** communication volumes, unique-number counts, top caller/receiver summaries, hourly and weekday distributions, duration buckets and an optional exact-number profile with source record IDs.
- **Communication Relationship Intelligence:** directed pair summaries, reciprocal-pair counts, selected-number contact profile, comparison of two numbers' shared contacts and source record references for frequent pairs.
- Identifiers in aggregate relationship outputs are masked. Exact-number inputs are used only to filter the supplied records. These functions are descriptive and do not infer identity, coordination, intent, guilt or exact physical location.


## Version 2.0 changes
**Security:** no default credentials (random first-run admin password, forced change); strong secret auto-generated if absent; password policy; login lockout and constant-time failure path; roles read from the database on every request (deactivation takes effect instantly); admin user management; registration disabled by default; security headers.
**Data isolation:** analysts see only their own datasets, cases and evidence (admins see all); datasets can be attached to a case and any analysis can be narrowed with `?case_id=`.
**Integrity:** the audit log is hash-chained and verifiable via `/api/audit/verify`. Record `head_hash` outside the database (e.g. in the case file) to anchor it. An attacker with full database write access could rebuild the chain, so this is tamper-*evidence*, not an immutable ledger.
**Import:** exact reporting of unparseable rows (`rejected_rows`), original raw values preserved per record, bulk inserts with indexes, UTF-8/Latin-1 detection, rejection of files with no recognizable columns.
**Analytics:** common-numbers across towers and impossible-travel detection (both lead generators, not proof).
**Engineering:** pytest suite (20 tests), Dockerfile/compose, GitHub Actions CI.

## Remaining limitations (unchanged honesty)
Still not production-ready for real casework: no TLS termination (use a reverse proxy), no encryption at rest, no CSRF-hardened cookie sessions (bearer token in localStorage), in-memory login lockout (resets on restart), SQLite single-node, no external security review. Existing databases are migrated in place on first start.

## Version 2.1 — Aurora Glass UI and new features
**New design:** soft glass cards, indigo + coral palette, light/dark themes (toggle in the top bar, remembered per browser), animated hero illustration with parallax, count-up KPIs, staggered page transitions, card spotlight on hover, toasts, skeleton loaders, mobile menu, reduced-motion support.
**Command palette:** `Ctrl/Cmd + K` to jump to any page, run analyses, verify the audit chain, or search records.
**Dashboard insights:** data-health gauge (`/api/analysis/health-score`), weekday x hour heatmap (`/api/analysis/heatmap`), recent-activity feed (`/api/activity`).
**Case workspace:** analyst notes (`/api/cases/{id}/notes`) and a PDF case report with dataset/evidence SHA-256 values and the audit-chain head (`/api/cases/{id}/report.pdf`).
**Audit page:** one-click chain verification. **Password change:** in-app modal at first sign-in.
Tests: 22 (`python -m pytest -q`). Charts, map and graph load Chart.js/Leaflet/Cytoscape from CDNs, so the browser needs internet unless you bundle them locally.


## Live Monitoring and network map update
- Added **Live Monitoring** as a separate navigation section. It refreshes the newest uploaded records every 15 seconds while open and shows call/event fields, duration, tower IDs and IP fields if present in the uploaded source data.
- Added an interactive tower map inside **Communication Network**, in addition to the contact graph. Both map views use only valid latitude/longitude supplied in authorized records; neither provides GPS tracking.
- Fixed an invalid `async` declaration in the map loader that could prevent the entire frontend JavaScript bundle from running.
- Added defensive handling when Leaflet or Cytoscape CDN libraries fail to load, plus map size invalidation after hidden panels become visible.
- Added `/api/analysis/live-monitor` for newest uploaded rows and IP/session fields present in raw source columns.
- The monitor is a near-live view of data already uploaded to this app. Real telecom live monitoring requires a lawful operator feed/API; a SIM number or CDR alone cannot reveal live IP/GPS.
- Sample data now includes documentation-only TEST-NET IP values to demonstrate IP-field parsing.

## Version 2.3 — Mobile Location Intelligence + Smart Motion UI

New sidebar section **MOBILE LOCATION INTELLIGENCE**:

| Section | What it does |
|---|---|
| Mobile Number Search | Validates/normalizes a mobile number (7–15 digits) and offers next steps |
| GPS Sharing | Creates a secure, hashed, expiring one-time link (5 min – 24 h) with a mandatory stated purpose; Copy link and WhatsApp share |
| CDR Tower Analysis | Searches *your uploaded, authorized* CDR records for the number (matches with/without country code) and lists towers, first/last seen and coordinates |
| Location Map | Consented GPS points (with accuracy circle) and tower positions on a Leaflet map |
| Location History | All sharing requests (masked numbers), status, points, last accuracy, Revoke |

**How GPS sharing works:** analyst enters number → generates link → sends it → recipient opens `/share/<token>` and reads who is asking and why → recipient clicks **I agree** (consent is recorded first) → browser asks for GPS permission → coordinates + accuracy (m) are sent every ~5 s while the page is open → shown on the Location Map. The recipient can **Decline** or **Stop sharing** at any time; the analyst can **Revoke**.

**Important limits:** a mobile number alone cannot reveal someone's live GPS position. If permission is refused, nothing is collected. CDR tower results are an approximate coverage area, not exact GPS. Every request, consent, decline, revoke and CDR search is written to the hash-chained audit log. Tokens are stored only as SHA-256 hashes, so a link cannot be recovered after it is shown once.

**Phones need HTTPS for GPS.** Browsers block geolocation on plain `http://` (except localhost). To let a real recipient use the link, serve the app over HTTPS and set `PUBLIC_BASE_URL=https://your-host` in `.env`.

New routes: `GET /api/location/validate`, `POST|GET /api/location/requests`, `POST /api/location/requests/{id}/revoke`, `GET /api/location/points`, `GET /api/location/cdr-search`; public recipient routes `GET /share/{token}`, `GET /api/share/{token}`, `POST /api/share/{token}/consent|location|stop`.

**UI:** purple sidebar with curved active tab, flat white cards, coloured KPI tiles, animated count-ups, staggered/scroll reveals, 3D card tilt, button ripples, animated charts, page-change progress bar. All motion is disabled automatically for users who prefer reduced motion. Layout/markup of the original pages is unchanged.

Tests: `python -m pytest -q tests` (31 tests incl. `tests/test_location.py`).


## GPS sharing links and Google Maps

The generated `/share/<token>` URL is a consent page, not a Google Maps URL. The recipient must open it, explicitly agree, and grant browser location permission before any GPS point is collected. After a point is shared, the authenticated Location Map shows it; open a marker and choose **Open in Google Maps** to view the captured coordinates. Tower markers similarly open the supplied tower-site coordinates (not a handset's live GPS).

For links sent to another phone, set `PUBLIC_BASE_URL` in `.env` to the app's real, publicly reachable HTTPS address (for example, your deployed domain). Do not use `localhost`, `127.0.0.1`, or a private LAN address: those addresses are not reachable from another person's phone. Restart the server after changing `.env`.


## 10. Deploy this demo build to Vercel

Vercel detects the FastAPI `app` exported by the root `index.py` entrypoint. The `vercel.json` function configuration explicitly includes the existing `frontend/` assets, so the current UI and `/static` mount continue to use same-origin `/api/...` endpoints. See [VERCEL_DEPLOYMENT.md](VERCEL_DEPLOYMENT.md) for the deployment checklist.

1. Push the **contents of this folder** to a GitHub repository (the `index.py` file must be at the repository root).
2. In Vercel, choose **Add New → Project**, import that repository, and leave the Root Directory as `./`.
3. In **Project → Settings → Environment Variables**, add:
   - `ADMIN_PASSWORD` = a unique strong password (12+ characters; use upper/lowercase, number and symbol).
   - `SECRET_KEY` = a random secret of at least 32 characters. Keep it private and stable between deployments.
   - `ALLOW_REGISTRATION` = `false` (recommended; create analyst accounts as admin).
4. Deploy. Then test `https://YOUR-DEPLOYMENT.vercel.app/api/health` and open the homepage.

### Important Vercel limitations

- This is a **demo/preview deployment configuration**, not production storage. Vercel Functions are stateless and `/tmp` is temporary: SQLite users, uploaded datasets, evidence files, and reports can disappear on a cold start or be isolated between instances. Do not use this deployment for real investigative records.
- The default Vercel request-body limit is 4.5 MB. This build limits each CSV/evidence file to 3 MB; multiple files in one batch share the same request-body limit. Larger reliable uploads need object storage/direct uploads.
- For a persistent production deployment, move SQLite to a managed PostgreSQL database and uploaded evidence to durable object storage, then deploy the API on a host/storage architecture designed for persistent workloads. Keep sensitive CDR data out of public repositories and Vercel's ephemeral filesystem.
- Do not commit `.env`, database files, evidence, uploaded CDRs, or generated reports.

## Public GPS links (v2.6.0)

Phones can only open the consent page through a public HTTPS address. Start everything with one command:

```
python run_public.py        # or: .\run_public.ps1
```

It starts a free Cloudflare quick tunnel (`winget install Cloudflare.cloudflared`), reads the public address, and every
GPS link you generate uses it automatically. Keep the window open; a new address is created each time you start it.
Leave `PUBLIC_BASE_URL` blank in `.env`. If you use a fixed domain, set `PUBLIC_BASE_URL` to it instead.
The GPS page shows the current public address and has a **Refresh address** button; the top bar has a **Refresh**
button that reloads the page and clears cached files.

## v2.7 additions

- **Share options:** WhatsApp, SMS (opens your SMS app) and a QR code (generated on the server, shown with the link once).
- **Purpose templates:** built-in and personal templates on the GPS page ("Save as template" / "Delete").
- **Link to a case:** pick a case when generating a link; GPS points, towers and notes then appear together in the case.
- **Movement trail:** Location Map has a "trail" option that joins each person's GPS points in time order.
- **Case location report:** PDF and Excel (map drawing, GPS timeline, tower list, notes) from the Case workspace.
- **Fixed public address:** `python run_public.py --mode ngrok` (set `NGROK_DOMAIN`) or `--mode cloudflare` (set
  `CLOUDFLARE_TUNNEL_TOKEN` and `PUBLIC_BASE_URL`). Default `quick` mode gets a new address each start. The current
  address is written to `public_address.txt`.
- **Daily backups:** database copied to `data/backups/` once a day (keeps 14; `BACKUP_ENABLED`, `BACKUP_KEEP`, `BACKUP_DIR`).
  Admins can list/run backups at `/api/admin/backups`.
- **Health page:** open `/health` (app, database, public address reachability, last backup). `/api/health` stays public and minimal.
- **Windows auto-start:** `.\install_autostart.ps1` starts the app and tunnel at logon (hidden, logs in `logs\`);
  remove with `.\uninstall_autostart.ps1`.
- **Tests:** `pip install -r requirements-dev.txt` then `python -m pytest` (links, consent, expiry, revoke, templates,
  reports, backups, health).

## v2.8 Forensic Suite (sidebar: Forensic Suite)

Works on the tower dumps / CDR files you already uploaded. Results are investigative leads, not proof.

| Tab | What it does |
|---|---|
| Intersection | Numbers present in every ticked file (or at least 2 / 3). CSV export. |
| IMEI / SIM swap | One IMEI with several numbers/IMSIs, or one number with several IMEIs (burner / SIM-swap indicators). |
| Co-travelers | Pairs of numbers on the same towers close in time as **one continuous trip** (window + max gap, min shared towers). |
| Call patterns | 24-hour heatmap, voice vs SMS, duration buckets, late-night and burst flags for one number or all. |
| Sector map | Azimuth/beamwidth wedges per tower, animated movement playback, circle/polygon geofence with CSV export of the records inside, KML/KMZ export of towers and of a movement path. |
| Protected share · Court report | Password-protected, expiring, revocable report links (`/r/<token>`) with automatic masking of bystander numbers (`90XXXXXX03`); one-click court-style PDF per case. |
| Lookup tables | IMEI TAC -> brand/model and MSISDN prefix -> operator/circle. |

**Lookup tables are empty by design** so the app never shows a wrong phone model or operator. An administrator imports a
verified CSV (`tac,brand,model` and `prefix,operator,circle`) in the Lookup tables tab. Prefix data is only approximate
because of number portability.

Optional CDR columns used when present: `imei`, `imsi`, `azimuth`, `beamwidth`, `latitude`, `longitude`, `tower_id`,
`event_type`, `duration`. Try it with fictional data: `python scripts/generate_forensic_sample.py` (writes `data/sample/*.csv`).
Tests: `python -m pytest`.
