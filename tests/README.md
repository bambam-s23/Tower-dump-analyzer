Run the suite from the project root: `pip install -r requirements-dev.txt && python -m pytest -q`

- `test_security.py` – auth, lockout, forced password change, role enforcement, tamper-evident audit log
- `test_isolation_and_import.py` – per-user / per-case isolation, evidence hashing, import reporting
- `test_analytics.py` – common-numbers, impossible-travel, and regression checks on existing analyses
