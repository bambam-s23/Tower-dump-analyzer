"""Vercel entrypoint for the Tower Dump Analyzer FastAPI application.

Set ADMIN_PASSWORD and SECRET_KEY in Vercel Project Settings before deploying.
SQLite and uploaded files use /tmp on Vercel and are therefore demo-only/ephemeral.
"""
import os

# Keep all writable runtime data out of Vercel's read-only deployment filesystem.
os.environ.setdefault("DATABASE_PATH", "/tmp/tower-dump-analyzer/tower_dump.db")
os.environ.setdefault("UPLOAD_DIR", "/tmp/tower-dump-analyzer/uploads")
os.environ.setdefault("MAX_UPLOAD_MB", "3")

from backend.app.main import app  # noqa: E402
