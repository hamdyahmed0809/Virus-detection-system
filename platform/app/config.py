"""Application configuration for Virus detection system."""

from __future__ import annotations

import os
import secrets
from pathlib import Path


PLATFORM_DIR = Path(__file__).resolve().parent.parent
ROOT_DIR = PLATFORM_DIR.parent
ARTIFACTS_DIR = ROOT_DIR / "model" / "artifacts"
MODEL_DIR = ROOT_DIR / "model"
PDF_FEATURES_CFG = MODEL_DIR / "configs" / "pdf_features.json"

STORAGE_DIR = PLATFORM_DIR / "storage"
UPLOAD_DIR = STORAGE_DIR / "uploads"
QUARANTINE_DIR = STORAGE_DIR / "quarantine"
REPORTS_DIR = STORAGE_DIR / "reports"
FRONTEND_DIR = PLATFORM_DIR / "frontend"

for _d in (STORAGE_DIR, UPLOAD_DIR, QUARANTINE_DIR, REPORTS_DIR):
    _d.mkdir(parents=True, exist_ok=True)

APP_NAME = "Virus detection system"
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    f"sqlite:///{(STORAGE_DIR / 'virus_detection.db').as_posix()}",
)

_SECRET_FILE = STORAGE_DIR / ".session_secret"
if os.getenv("VDS_SECRET_KEY"):
    SECRET_KEY = os.environ["VDS_SECRET_KEY"]
elif _SECRET_FILE.exists():
    SECRET_KEY = _SECRET_FILE.read_text(encoding="utf-8").strip()
else:
    SECRET_KEY = secrets.token_hex(32)
    _SECRET_FILE.write_text(SECRET_KEY, encoding="utf-8")

MAX_UPLOAD_BYTES = int(os.getenv("VDS_MAX_UPLOAD_MB", "25")) * 1024 * 1024
SESSION_COOKIE_NAME = "vds_session"
SESSION_TTL_SECONDS = 60 * 60 * 12
