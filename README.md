# Tower Dump Analyzer

### Advanced Telecom Data Analysis & Investigation Platform

Tower Dump Analyzer is a Python-based web application developed to make working with telecom datasets easier. It allows users to upload Call Detail Records (CDRs) and tower data, explore communication patterns, review tower activity and generate reports from the available records.

The project brings several analysis tools into one dashboard, including CSV data processing, communication relationship analysis, tower mapping, investigation cases and evidence verification.

It is designed for authorized data analysis and uses statistical observations to help users review records. It does not determine a person's identity, intent or involvement in any activity.

---

## Overview

Working with multiple telecom CSV files can become difficult when records need to be checked and compared manually. This project provides a single place to import datasets and explore the information they contain.

Users can upload multiple CSV files, review communication details, compare records across datasets and use different tools to examine the results.

The application also includes investigation timelines, a relationship graph, location-related features, audit records and downloadable reports.

## Key Features

### 1. Telecom Data Analysis

- Upload and process 1–23 CSV files at a time.
- Support different column names for common telecom fields.
- Review caller, receiver, timestamp, duration and tower information.
- Compare records from multiple uploaded files.
- Check missing values, duplicate records and data quality issues.
- View communication activity through the dashboard.

### 2. Communication Relationship Analysis

- Review communication between caller and receiver numbers.
- Calculate communication frequency and duration.
- Explore frequently occurring number pairs.
- Review reciprocal communication relationships.
- Compare shared contacts between selected numbers.
- View hourly and weekday communication patterns.

### 3. Tower & Location Analysis

- Display tower locations using coordinates provided in the dataset.
- Review records associated with individual towers.
- Find numbers appearing across multiple towers.
- Identify possible unusual movement patterns for further review.
- Display consent-based GPS locations when available.

*Tower locations represent network-record information. They should not be treated as the exact GPS location of a mobile device.*

### 4. Investigation Workspace

- Create and manage investigation cases.
- Review records in chronological order.
- Use filters to search uploaded datasets.
- Compare information across different files.
- Add investigation notes.
- Associate uploaded evidence with cases.

### 5. Evidence Integrity & Audit

- Generate SHA-256 hashes for evidence files.
- Verify evidence integrity when required.
- Record evidence intake and verification events.
- Maintain a hash-chained audit log.
- Check the integrity of recorded audit events.

### 6. Dashboard & Reports

- View important analysis results in one dashboard.
- Explore communication graphs and tower maps.
- Review data quality and activity summaries.
- Generate PDF reports.
- Export analysis data to Excel and CSV.
- Generate case-related reports.

### 7. Live Monitoring

- View recently uploaded records in a separate monitoring section.
- Automatically refresh the displayed records every 15 seconds.
- Review available event, duration, tower and IP-related fields.
- Display information based on the columns available in the uploaded dataset.

*Live Monitoring displays data already uploaded to the application. It does not connect directly to a telecom operator's live network.*

### 8. Mobile Location Intelligence

- Validate and normalize mobile number formats.
- Generate expiring GPS-sharing links.
- Allow recipients to accept or decline location-sharing requests.
- Search authorized uploaded CDR records for a selected number.
- Display consented GPS points and available tower coordinates on a map.
- Review location-sharing history and revoke active requests.

*GPS sharing requires the recipient's consent and browser location permission. A mobile number alone cannot reveal someone's live GPS position.*

---

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, FastAPI |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Data Processing | Python, Pandas |
| Charts | Chart.js |
| Maps | Leaflet |
| Relationship Graph | Cytoscape.js |
| Security | SHA-256, password hashing, audit verification |
| Testing | Pytest |
| Containerization | Docker, Docker Compose |
| Version Control | Git, GitHub |

## Project Structure

```text
tower-dump-analyzer/
│
├── backend/
│   └── app/
│
├── frontend/
│   ├── index.html
│   └── static/
│
├── data/
├── reports/
├── storage/
│   └── uploads/
│
├── scripts/
│   └── generate_sample_data.py
│
├── tests/
├── .github/
│
├── .env.example
├── .gitignore
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── requirements-dev.txt
├── run.py
├── run.ps1
└── README.md
```

## Installation & Setup

### Requirements

- Windows 10 or Windows 11
- Python 3.11 or 3.12 recommended
- PowerShell
- Internet connection for external visualization libraries and map tiles

### 1. Clone the repository

```bash
git clone https://github.com/bambam-s23/Tower-dump-analyzer.git
```

### 2. Open the project directory

```bash
cd Tower-dump-analyzer
```

### 3. Create a virtual environment

```powershell
py -3 -m venv .venv
```

### 4. Activate the environment

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 6. Configure the environment

```powershell
Copy-Item .env.example .env
```

Review the `.env` file and configure the required local settings.

### 7. Run the application

```powershell
.\run.ps1
```

Alternatively, start it manually:

```powershell
python run.py
```

### 8. Open the application

Once the server starts, open:

```text
http://127.0.0.1:8000
```

Interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

## Testing with Sample Data

The project includes a sample data generator so that the application can be tested without using real subscriber records.

Run the following command from the project directory:

```powershell
python scripts/generate_sample_data.py
```

Open the application, go to **Data Import Center**, select the generated CSV files and click **Upload & analyze**.

## API Overview

Some of the main API endpoints available in the application are listed below.

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | Check application health |
| `POST /api/auth/login` | User login |
| `POST /api/upload` | Upload CSV datasets |
| `GET /api/dashboard` | Dashboard information |
| `GET /api/analysis/overview` | Analysis overview |
| `GET /api/analysis/network` | Communication network |
| `GET /api/analysis/towers` | Tower analysis |
| `GET /api/analysis/relationships` | Relationship analysis |
| `POST /api/cases` | Create an investigation case |
| `GET /api/audit` | Review audit events |
| `GET /api/audit/verify` | Verify the audit chain |

For the complete endpoint list and request details, use the interactive API documentation at `/docs`.

## Development Notes

The application has been updated in several stages. Some of the major additions include:

- Support for multiple CSV uploads and cross-file analysis.
- Communication relationship summaries and investigation timelines.
- Data quality checks and anomaly-related observations.
- Evidence verification using SHA-256.
- Investigation cases, notes and report generation.
- Dashboard improvements, themes and responsive interface updates.
- Live Monitoring for recently uploaded records.
- Consent-based GPS sharing and mobile location features.

The frontend uses Chart.js, Leaflet and Cytoscape.js for charts, maps and relationship graphs. These libraries and map tiles may require an internet connection.

## Security & Privacy

This application is intended for authorized analysis and development use.

- Use synthetic data or records you are legally permitted to process.
- Do not upload real subscriber information, phone numbers or confidential investigation records to a public repository.
- Change application secrets and administrator credentials before shared use.
- Restrict access to uploaded files and the local database.
- Use HTTPS when GPS-sharing links need to be accessed by other devices.
- Preserve original evidence files and follow appropriate evidence-handling procedures.

The analysis features provide observations for human review. They do not establish identity, guilt, intent or exact physical location.

## Current Limitations

This project is a locally runnable development application and is not a certified forensic evidence system.

Some areas still require additional work before production or organizational deployment, including:

- Encryption of stored data.
- HTTPS configuration and stronger session protection.
- Additional access-control and security testing.
- Backup, restore and data-retention workflows.
- More advanced statistical and machine-learning analysis.
- Independent security review.

The application should not be exposed to the public internet or used for sensitive real-world investigations without the necessary security improvements and authorization.

---

## Author

**Bambam Sahu**

GitHub: [@bambam-s23](https://github.com/bambam-s23)

Project Repository: [Tower Dump Analyzer](https://github.com/bambam-s23/Tower-dump-analyzer)

*This project is part of my hands-on work with Python, data analysis, web development and cybersecurity-related investigation tools.*
