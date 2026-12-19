"""SQLAlchemy ORM models and database initialization (PostgreSQL & SQLite compatible)."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

from .config import DATABASE_URL


connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, future=True, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(160), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    role = Column(String(32), nullable=False, default="user")  # admin | user
    password_hash = Column(String(256), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class ScanRecord(Base):
    __tablename__ = "scans"

    id = Column(String(36), primary_key=True)
    filename = Column(String(255), nullable=False)
    claimed_extension = Column(String(32), nullable=False, default="")
    detected_family = Column(String(32), nullable=False)  # pe | pdf
    detected_format = Column(String(64), nullable=False)  # Windows PE32 / PE64 / PDF
    extension_mismatch = Column(Boolean, default=False, nullable=False)
    sha256 = Column(String(64), nullable=False, index=True)
    file_size = Column(Integer, nullable=False)
    verdict = Column(String(32), nullable=False, index=True)  # Benign | Suspicious | Malicious | Uncertain
    risk_score = Column(Float, nullable=False)
    confidence = Column(Float, nullable=False)
    model_disagreement = Column(Float, nullable=False, default=0.0)
    response_action = Column(String(64), nullable=False)
    model_scores = Column(JSON, nullable=False, default=dict)
    shap_explanation = Column(JSON, nullable=False, default=dict)
    static_indicators = Column(JSON, nullable=False, default=dict)
    storage_path = Column(String(512), nullable=True)
    uploaded_by = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    incident = relationship("Incident", back_populates="scan", uselist=False)
    quarantine_item = relationship("QuarantineItem", back_populates="scan", uselist=False)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(36), ForeignKey("scans.id"), unique=True, nullable=False)
    severity = Column(String(32), nullable=False)  # Medium | High | Critical
    status = Column(String(32), nullable=False, default="Open")  # Open | Reviewing | Resolved | FalsePositive
    notes = Column(Text, nullable=False, default="")
    reviewed_by = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    scan = relationship("ScanRecord", back_populates="incident")


class QuarantineItem(Base):
    __tablename__ = "quarantine_items"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(36), ForeignKey("scans.id"), unique=True, nullable=False)
    sha256 = Column(String(64), nullable=False, index=True)
    original_filename = Column(String(255), nullable=False)
    quarantine_path = Column(String(512), nullable=False)
    status = Column(String(32), nullable=False, default="Quarantined")  # Quarantined | Restored | Deleted
    approval_status = Column(String(32), nullable=False, default="Pending")  # Pending | Approved | Rejected
    approved_by = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    scan = relationship("ScanRecord", back_populates="quarantine_item")


class HashBlocklist(Base):
    __tablename__ = "hash_blocklist"

    id = Column(Integer, primary_key=True, autoincrement=True)
    sha256 = Column(String(64), unique=True, nullable=False, index=True)
    reason = Column(String(255), nullable=False)
    added_by = Column(String(64), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class UserHashBlocklist(Base):
    """Per-user personal blocklist entries; only affects the owning user."""

    __tablename__ = "user_hash_blocklist"
    __table_args__ = (UniqueConstraint("owner_username", "sha256", name="uq_user_hash_sha"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    owner_username = Column(String(64), nullable=False, index=True)
    sha256 = Column(String(64), nullable=False, index=True)
    filename = Column(String(255), nullable=True)
    reason = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    actor = Column(String(64), nullable=False)
    action = Column(String(64), nullable=False, index=True)
    target_type = Column(String(32), nullable=False)
    target_id = Column(String(64), nullable=False)
    outcome = Column(String(32), nullable=False, default="Success")
    details = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
