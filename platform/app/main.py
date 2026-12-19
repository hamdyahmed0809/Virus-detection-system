"""FastAPI backend for Virus detection system."""

from __future__ import annotations

import hashlib
import json
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

import anyio
from fastapi import Depends, FastAPI, File, Form, HTTPException, Response, UploadFile, status
from fastapi.responses import HTMLResponse, Response as FastAPIResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import desc, func, or_, text
from sqlalchemy.orm import Session

from .analyzer import analysis_engine, build_user_findings
from .config import (
    APP_NAME,
    ARTIFACTS_DIR,
    FRONTEND_DIR,
    MAX_UPLOAD_BYTES,
    QUARANTINE_DIR,
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    UPLOAD_DIR,
)
from .database import (
    AuditLog,
    Base,
    HashBlocklist,
    Incident,
    QuarantineItem,
    ScanRecord,
    SessionLocal,
    User,
    UserHashBlocklist,
    engine,
    get_db,
    utcnow,
)
from .reporting import build_scan_pdf_report
from .security import (
    create_session_token,
    get_current_user,
    hash_password,
    require_admin,
    verify_password,
)


def _upsert_blocklist(db: Session, sha256: str, reason: str, added_by: str) -> None:
    """Insert a new active blocklist entry or reactivate an existing inactive one."""
    existing = db.query(HashBlocklist).filter(HashBlocklist.sha256 == sha256).first()
    if existing is not None:
        existing.is_active = True
        existing.reason = reason
        existing.added_by = added_by
    else:
        db.add(
            HashBlocklist(
                sha256=sha256,
                reason=reason,
                added_by=added_by,
            )
        )


def _upsert_user_blocklist(
    db: Session,
    owner_username: str,
    sha256: str,
    reason: str,
    filename: Optional[str] = None,
) -> None:
    """Insert or reactivate a personal blocklist entry scoped solely to one user."""
    existing = (
        db.query(UserHashBlocklist)
        .filter(UserHashBlocklist.owner_username == owner_username, UserHashBlocklist.sha256 == sha256)
        .first()
    )
    if existing is not None:
        existing.is_active = True
        existing.reason = reason
        if filename:
            existing.filename = filename
    else:
        db.add(
            UserHashBlocklist(
                owner_username=owner_username,
                sha256=sha256,
                filename=filename,
                reason=reason,
            )
        )


def _log_audit(
    db: Session,
    actor: str,
    action: str,
    target_type: str,
    target_id: str,
    details: Optional[dict] = None,
    outcome: str = "Success",
) -> None:
    db.add(
        AuditLog(
            actor=actor,
            action=action,
            target_type=target_type,
            target_id=str(target_id),
            outcome=outcome,
            details=details or {},
        )
    )


def _ensure_schema_and_seed() -> None:
    Base.metadata.create_all(bind=engine)
    with engine.begin() as conn:
        cols = {row[1] for row in conn.execute(text("PRAGMA table_info(users)")).fetchall()}
        if "email" not in cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN email VARCHAR(160)"))
        if "last_login_at" not in cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN last_login_at DATETIME"))

    with SessionLocal() as db:
        # Backfill missing emails on legacy seeded accounts and migrate analyst -> user
        legacy_analyst = db.query(User).filter(User.username == "analyst").first()
        existing_user = db.query(User).filter(User.username == "user").first()
        if legacy_analyst and not existing_user:
            legacy_analyst.username = "user"
            legacy_analyst.full_name = "Standard User"
            legacy_analyst.email = "user@vds.local"
            legacy_analyst.role = "user"
            legacy_analyst.password_hash = hash_password("User@123")
            db.query(ScanRecord).filter(ScanRecord.uploaded_by == "analyst").update(
                {"uploaded_by": "user"}
            )
            db.flush()
        elif legacy_analyst:
            legacy_analyst.role = "user"
            if not legacy_analyst.email:
                legacy_analyst.email = "analyst@vds.local"

        for u in db.query(User).all():
            if not u.email:
                u.email = f"{u.username}@vds.local"
            if u.role == "analyst":
                u.role = "user"

        if not db.query(User).filter(User.username == "admin").first():
            db.add(
                User(
                    username="admin",
                    email="admin@vds.local",
                    full_name="Security Administrator",
                    role="admin",
                    password_hash=hash_password("Admin@123"),
                )
            )
        if not db.query(User).filter(User.username == "user").first():
            db.add(
                User(
                    username="user",
                    email="user@vds.local",
                    full_name="Standard User",
                    role="user",
                    password_hash=hash_password("User@123"),
                )
            )
        db.commit()


@asynccontextmanager
async def lifespan(_: FastAPI):
    _ensure_schema_and_seed()
    yield


app = FastAPI(title=APP_NAME, version="1.1.0", lifespan=lifespan)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")
if ARTIFACTS_DIR.exists():
    app.mount("/artifacts", StaticFiles(directory=str(ARTIFACTS_DIR)), name="artifacts")


class LoginRequest(BaseModel):
    username: str
    password: str


class RegisterRequest(BaseModel):
    username: str
    email: str
    password: str
    full_name: str = ""


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


class IncidentUpdateRequest(BaseModel):
    status: str
    notes: str = ""
    decision: Optional[str] = None  # "Benign" | "Malicious" | None


class BlocklistRequest(BaseModel):
    sha256: str
    reason: str


class UnblockShaRequest(BaseModel):
    sha256: str


def _active_blocked_shas(db: Session) -> set[str]:
    rows = db.query(HashBlocklist.sha256).filter(HashBlocklist.is_active.is_(True)).all()
    return {r[0] for r in rows}


def _user_blocked_shas(db: Session, username: str) -> set[str]:
    rows = (
        db.query(UserHashBlocklist.sha256)
        .filter(UserHashBlocklist.owner_username == username, UserHashBlocklist.is_active.is_(True))
        .all()
    )
    return {r[0] for r in rows}


def _user_profile_dict(user: User, db: Session) -> dict:
    total_scans = db.query(ScanRecord).filter(ScanRecord.uploaded_by == user.username).count()
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "created_at": user.created_at.isoformat(),
        "total_scans": total_scans,
    }


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    index_file = FRONTEND_DIR / "index.html"
    if not index_file.exists():
        return HTMLResponse("<h1>Virus detection system</h1><p>Frontend not found.</p>")
    return HTMLResponse(index_file.read_text(encoding="utf-8"))


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "app": APP_NAME}


@app.post("/api/auth/register")
def register(body: RegisterRequest, response: Response, db: Session = Depends(get_db)) -> dict:
    username = body.username.strip()
    email = body.email.strip().lower()
    password = body.password
    if len(username) < 3 or " " in username:
        raise HTTPException(
            status_code=400, detail="Username must be at least 3 characters without spaces."
        )
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")
    if len(password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters.")

    dup = (
        db.query(User)
        .filter(or_(User.username == username, func.lower(User.email) == email))
        .first()
    )
    if dup:
        raise HTTPException(status_code=409, detail="Username or email is already registered.")

    new_user = User(
        username=username,
        email=email,
        full_name=(body.full_name.strip() or username),
        role="user",
        password_hash=hash_password(password),
        last_login_at=utcnow(),
    )
    db.add(new_user)
    db.flush()
    token = create_session_token(new_user.username, new_user.role)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
    )
    _log_audit(db, new_user.username, "REGISTER", "User", new_user.username, details={"email": email})
    db.commit()
    return _user_profile_dict(new_user, db)


@app.post("/api/auth/login")
def login(body: LoginRequest, response: Response, db: Session = Depends(get_db)) -> dict:
    ident = body.username.strip()
    user = (
        db.query(User)
        .filter(
            or_(User.username == ident, func.lower(User.email) == ident.lower()),
            User.is_active.is_(True),
        )
        .first()
    )
    if not user or not verify_password(body.password, user.password_hash):
        _log_audit(db, ident, "LOGIN", "User", ident, outcome="Failed")
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    user.last_login_at = utcnow()
    token = create_session_token(user.username, user.role)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
    )
    _log_audit(db, user.username, "LOGIN", "User", user.username)
    db.commit()
    return _user_profile_dict(user, db)


@app.post("/api/auth/logout")
def logout(response: Response) -> dict:
    response.delete_cookie(SESSION_COOKIE_NAME)
    return {"status": "logged_out"}


@app.get("/api/auth/me")
def me(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    return _user_profile_dict(user, db)


@app.post("/api/auth/change-password")
def change_password(
    body: ChangePasswordRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    if not verify_password(body.current_password, user.password_hash):
        _log_audit(db, user.username, "PASSWORD_CHANGE", "User", user.username, outcome="Failed")
        db.commit()
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    if len(body.new_password) < 6:
        raise HTTPException(status_code=400, detail="New password must be at least 6 characters.")
    if body.new_password == body.current_password:
        raise HTTPException(
            status_code=400, detail="New password must be different from current password."
        )
    user.password_hash = hash_password(body.new_password)
    _log_audit(db, user.username, "PASSWORD_CHANGE", "User", user.username)
    db.commit()
    return {"status": "password_updated"}


@app.get("/api/ai-metrics")
def ai_metrics(admin: User = Depends(require_admin)) -> dict:
    _ = admin
    payload: dict = {}
    for family in ("pe", "pdf"):
        fam_dir = ARTIFACTS_DIR / family
        card_path = fam_dir / "model_card.json"
        dl_path = fam_dir / "dl_report.json"
        entry: dict = {}
        if card_path.exists():
            entry["ml"] = json.loads(card_path.read_text(encoding="utf-8"))
        if dl_path.exists():
            entry["dl"] = json.loads(dl_path.read_text(encoding="utf-8"))
        entry["roc_plot_url"] = (
            f"/artifacts/{family}/roc_comparison.png"
            if (fam_dir / "roc_comparison.png").exists()
            else None
        )
        payload[family] = entry
    return payload


@app.get("/api/dashboard")
def dashboard(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    is_admin = user.role == "admin"
    scan_q = db.query(ScanRecord)
    if not is_admin:
        scan_q = scan_q.filter(ScanRecord.uploaded_by == user.username)
    scans = scan_q.order_by(desc(ScanRecord.created_at)).all()

    verdict_counts = {"Benign": 0, "Suspicious": 0, "Uncertain": 0, "Malicious": 0}
    family_counts = {"pe": 0, "pdf": 0}
    for s in scans:
        verdict_counts[s.verdict] = verdict_counts.get(s.verdict, 0) + 1
        family_counts[s.detected_family] = family_counts.get(s.detected_family, 0) + 1

    totals: dict = {
        "scans": len(scans),
        "benign": verdict_counts["Benign"],
        "malicious": verdict_counts["Malicious"],
        "under_review": verdict_counts["Suspicious"] + verdict_counts["Uncertain"],
    }
    if is_admin:
        totals["total_users"] = db.query(User).filter(User.is_active.is_(True)).count()
        totals["open_incidents"] = (
            db.query(Incident).filter(Incident.status.in_(["Open", "Reviewing"])).count()
        )
        totals["quarantined"] = (
            db.query(QuarantineItem).filter(QuarantineItem.status == "Quarantined").count()
        )
        totals["blocklisted_hashes"] = (
            db.query(HashBlocklist).filter(HashBlocklist.is_active.is_(True)).count()
        )

    recent = []
    for s in scans[:8]:
        row = {
            "id": s.id,
            "filename": s.filename,
            "file_size": s.file_size,
            "detected_format": s.detected_format,
            "detected_family": s.detected_family,
            "verdict": s.verdict,
            "response_action": s.response_action,
            "uploaded_by": s.uploaded_by,
            "created_at": s.created_at.isoformat(),
        }
        if is_admin:
            row["risk_score"] = s.risk_score
            row["confidence"] = s.confidence
        recent.append(row)

    payload = {
        "role": user.role,
        "totals": totals,
        "verdict_counts": verdict_counts,
        "family_counts": family_counts,
        "recent_scans": recent,
    }
    if is_admin:
        all_users = db.query(User).order_by(desc(User.last_login_at), User.created_at).all()
        payload["users"] = [_user_profile_dict(u, db) for u in all_users]
        inc_rows = db.query(Incident).order_by(desc(Incident.created_at)).limit(6).all()
        payload["recent_incidents"] = [
            {
                "id": inc.id,
                "scan_id": inc.scan_id,
                "filename": inc.scan.filename if inc.scan else "",
                "verdict": inc.scan.verdict if inc.scan else "",
                "severity": inc.severity,
                "status": inc.status,
                "created_at": inc.created_at.isoformat(),
            }
            for inc in inc_rows
        ]
    return payload


@app.post("/api/scans/upload")
async def upload_and_scan(
    file: UploadFile = File(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    raw_name = Path(file.filename or "sample.bin").name[:255]
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds maximum limit of {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.",
        )

    try:
        result = await anyio.to_thread.run_sync(analysis_engine.analyze_bytes, data, raw_name)
    except ValueError as exc:
        _log_audit(
            db,
            user.username,
            "SCAN_REJECTED",
            "File",
            raw_name,
            details={"reason": str(exc), "size": len(data)},
            outcome="Rejected",
        )
        db.commit()
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    scan_id = str(uuid.uuid4())
    sha256 = result["sha256"]

    # Check global admin blocklist first, then caller's own personal blocklist
    global_blocked = (
        db.query(HashBlocklist)
        .filter(HashBlocklist.sha256 == sha256, HashBlocklist.is_active.is_(True))
        .first()
    )
    user_blocked = (
        db.query(UserHashBlocklist)
        .filter(
            UserHashBlocklist.owner_username == user.username,
            UserHashBlocklist.sha256 == sha256,
            UserHashBlocklist.is_active.is_(True),
        )
        .first()
    )
    blocked_entry = global_blocked or user_blocked
    verdict = result["verdict"]
    risk_score = result["risk_score"]
    if global_blocked is not None:
        verdict = "Malicious"
        risk_score = max(risk_score, 0.99)
        result["static_indicators"]["internal_blocklist_hit"] = global_blocked.reason
    elif user_blocked is not None:
        verdict = "Malicious"
        risk_score = max(risk_score, 0.99)
        result["static_indicators"]["personal_blocklist_hit"] = user_blocked.reason

    # Safe storage & policy response
    if verdict == "Benign":
        storage_path = UPLOAD_DIR / f"{scan_id}.bin"
        storage_path.write_bytes(data)
        response_action = "Allowed (Clean)"
    elif verdict in ("Suspicious", "Uncertain"):
        storage_path = QUARANTINE_DIR / f"{scan_id}.quar"
        storage_path.write_bytes(data)
        response_action = "Quarantined & Incident Opened (Review Required)"
    else:
        storage_path = QUARANTINE_DIR / f"{scan_id}.quar"
        storage_path.write_bytes(data)
        response_action = "Quarantined, Hash Blocklisted & Alerted"

    scan = ScanRecord(
        id=scan_id,
        filename=raw_name,
        claimed_extension=result["claimed_extension"],
        detected_family=result["family"],
        detected_format=result["format"],
        extension_mismatch=result["extension_mismatch"],
        sha256=sha256,
        file_size=result["file_size"],
        verdict=verdict,
        risk_score=risk_score,
        confidence=result["confidence"],
        model_disagreement=result["model_disagreement"],
        response_action=response_action,
        model_scores=result["model_scores"],
        shap_explanation=result["shap_explanation"],
        static_indicators=result["static_indicators"],
        storage_path=str(storage_path),
        uploaded_by=user.username,
    )
    db.add(scan)
    db.flush()

    if verdict in ("Suspicious", "Uncertain", "Malicious"):
        db.add(
            QuarantineItem(
                scan_id=scan_id,
                sha256=sha256,
                original_filename=raw_name,
                quarantine_path=str(storage_path),
                status="Quarantined",
                approval_status="Pending",
            )
        )
        severity = "Critical" if (verdict == "Malicious" and risk_score >= 0.9) else ("High" if verdict == "Malicious" else "Medium")
        db.add(
            Incident(
                scan_id=scan_id,
                severity=severity,
                status="Open",
                notes=f"Auto-created by policy engine ({verdict}, score={risk_score:.2%}).",
            )
        )

    if verdict == "Malicious" and blocked_entry is None:
        _upsert_blocklist(
            db,
            sha256=sha256,
            reason=f"Auto-blocked from scan {scan_id[:8]} ({raw_name})",
            added_by=user.username if user.role == "admin" else "system",
        )

    _log_audit(
        db,
        user.username,
        "SCAN_COMPLETED",
        "Scan",
        scan_id,
        details={"filename": raw_name, "sha256": sha256, "verdict": verdict, "risk_score": risk_score},
    )
    db.commit()

    is_admin_blocked = bool(global_blocked is not None or (verdict == "Malicious" and user_blocked is None))
    is_user_blocked = bool(user_blocked is not None)
    return _serialize_scan(
        scan,
        include_ai=(user.role == "admin"),
        blocked_by_admin=is_admin_blocked,
        blocked_by_user=is_user_blocked,
    )


def _serialize_scan(
    s: ScanRecord,
    include_ai: bool = False,
    blocked_by_admin: bool = False,
    blocked_by_user: bool = False,
) -> dict:
    findings = build_user_findings(
        verdict=s.verdict,
        family=s.detected_family,
        detected_format=s.detected_format,
        extension_mismatch=bool(s.extension_mismatch),
        static_indicators=s.static_indicators or {},
    )
    payload = {
        "id": s.id,
        "filename": s.filename,
        "claimed_extension": s.claimed_extension,
        "detected_family": s.detected_family,
        "detected_format": s.detected_format,
        "extension_mismatch": s.extension_mismatch,
        "sha256": s.sha256,
        "file_size": s.file_size,
        "verdict": s.verdict,
        "response_action": s.response_action,
        "user_findings": findings,
        "uploaded_by": s.uploaded_by,
        "blocked_by_admin": blocked_by_admin,
        "blocked_by_user": blocked_by_user,
        "is_blocked": bool(blocked_by_admin or blocked_by_user),
        "created_at": s.created_at.isoformat(),
    }
    if include_ai:
        payload.update(
            {
                "risk_score": s.risk_score,
                "confidence": s.confidence,
                "model_disagreement": s.model_disagreement,
                "model_scores": s.model_scores,
                "shap_explanation": s.shap_explanation,
                "static_indicators": s.static_indicators,
            }
        )
    return payload


@app.get("/api/scans")
def list_scans(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> list[dict]:
    is_admin = user.role == "admin"
    q = db.query(ScanRecord)
    if not is_admin:
        q = q.filter(ScanRecord.uploaded_by == user.username)
    scans = q.order_by(desc(ScanRecord.created_at)).limit(100).all()
    admin_shas = _active_blocked_shas(db)
    user_shas = set() if is_admin else _user_blocked_shas(db, user.username)
    return [
        _serialize_scan(
            s,
            include_ai=is_admin,
            blocked_by_admin=(s.sha256 in admin_shas),
            blocked_by_user=(s.sha256 in user_shas),
        )
        for s in scans
    ]


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    is_admin = user.role == "admin"
    scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if not is_admin and scan.uploaded_by != user.username:
        raise HTTPException(status_code=403, detail="Access denied")
    admin_hit = (
        db.query(HashBlocklist)
        .filter(HashBlocklist.sha256 == scan.sha256, HashBlocklist.is_active.is_(True))
        .first()
        is not None
    )
    user_hit = (
        not is_admin
        and db.query(UserHashBlocklist)
        .filter(
            UserHashBlocklist.owner_username == user.username,
            UserHashBlocklist.sha256 == scan.sha256,
            UserHashBlocklist.is_active.is_(True),
        )
        .first()
        is not None
    )
    return _serialize_scan(scan, include_ai=is_admin, blocked_by_admin=admin_hit, blocked_by_user=user_hit)


@app.get("/api/reports/{scan_id}/pdf")
def download_pdf_report(
    scan_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FastAPIResponse:
    is_admin = user.role == "admin"
    scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if not is_admin and scan.uploaded_by != user.username:
        raise HTTPException(status_code=403, detail="Access denied")
    pdf_bytes = build_scan_pdf_report(scan, include_ai_details=is_admin)
    _log_audit(db, user.username, "REPORT_DOWNLOAD", "Scan", scan_id)
    db.commit()
    return FastAPIResponse(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="VDS_Report_{scan_id[:8]}.pdf"'},
    )


@app.get("/api/incidents")
def list_incidents(admin: User = Depends(require_admin), db: Session = Depends(get_db)) -> list[dict]:
    _ = admin
    rows = db.query(Incident).order_by(desc(Incident.created_at)).all()
    return [
        {
            "id": inc.id,
            "scan_id": inc.scan_id,
            "filename": inc.scan.filename if inc.scan else "",
            "uploaded_by": inc.scan.uploaded_by if inc.scan else "",
            "verdict": inc.scan.verdict if inc.scan else "",
            "risk_score": inc.scan.risk_score if inc.scan else 0.0,
            "severity": inc.severity,
            "status": inc.status,
            "notes": inc.notes,
            "reviewed_by": inc.reviewed_by,
            "created_at": inc.created_at.isoformat(),
        }
        for inc in rows
    ]


@app.post("/api/incidents/{incident_id}/review")
def review_incident(
    incident_id: int,
    body: IncidentUpdateRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    allowed = ("Open", "Reviewing", "Resolved", "FalsePositive", "MarkSafe", "MarkMalicious")
    if body.status not in allowed:
        raise HTTPException(status_code=400, detail="Invalid incident status")

    decision = body.decision
    if body.status == "MarkSafe":
        decision = "Benign"
        inc.status = "FalsePositive"
    elif body.status == "MarkMalicious":
        decision = "Malicious"
        inc.status = "Resolved"
    else:
        inc.status = body.status

    inc.notes = body.notes or f"Reviewed ({inc.status}) by {admin.username}"
    inc.reviewed_by = admin.username

    if decision == "Benign" and inc.scan:
        inc.scan.verdict = "Benign"
        inc.scan.response_action = f"Approved Safe by {admin.username}"
        q_item = inc.scan.quarantine_item
        if q_item and q_item.status == "Quarantined":
            q_path = Path(q_item.quarantine_path).resolve()
            if q_path.exists() and q_path.parent == QUARANTINE_DIR.resolve():
                dest = UPLOAD_DIR / f"{q_item.scan_id}.bin"
                q_path.replace(dest)
                q_item.quarantine_path = str(dest)
            q_item.status = "Restored"
            q_item.approval_status = "Approved"
            q_item.approved_by = admin.username
    elif decision == "Malicious" and inc.scan:
        inc.scan.verdict = "Malicious"
        inc.scan.risk_score = max(inc.scan.risk_score, 0.90)
        inc.scan.response_action = f"Confirmed Malicious by {admin.username}"
        inc.severity = "Critical"
        _upsert_blocklist(
            db,
            sha256=inc.scan.sha256,
            reason=f"Confirmed Malicious by {admin.username} ({inc.scan.filename})",
            added_by=admin.username,
        )

    _log_audit(
        db,
        admin.username,
        "INCIDENT_REVIEW",
        "Incident",
        str(incident_id),
        details={"status": inc.status, "decision": decision},
    )
    db.commit()
    return {
        "id": inc.id,
        "status": inc.status,
        "verdict": inc.scan.verdict if inc.scan else None,
        "reviewed_by": inc.reviewed_by,
    }


@app.get("/api/quarantine")
def list_quarantine(admin: User = Depends(require_admin), db: Session = Depends(get_db)) -> list[dict]:
    _ = admin
    items = db.query(QuarantineItem).order_by(desc(QuarantineItem.created_at)).all()
    blocked_shas = _active_blocked_shas(db)
    return [
        {
            "id": q.id,
            "scan_id": q.scan_id,
            "sha256": q.sha256,
            "original_filename": q.original_filename,
            "uploaded_by": q.scan.uploaded_by if q.scan else "",
            "status": q.status,
            "approval_status": q.approval_status,
            "approved_by": q.approved_by,
            "verdict": q.scan.verdict if q.scan else "",
            "risk_score": q.scan.risk_score if q.scan else 0.0,
            "is_blocked": q.sha256 in blocked_shas,
            "created_at": q.created_at.isoformat(),
        }
        for q in items
    ]


@app.post("/api/quarantine/{item_id}/restore")
def restore_quarantine(
    item_id: int,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    item = db.query(QuarantineItem).filter(QuarantineItem.id == item_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="Quarantine item not found")
    if item.status == "Deleted":
        raise HTTPException(status_code=400, detail="Deleted sample cannot be restored")

    q_path = Path(item.quarantine_path).resolve()
    if q_path.exists() and q_path.parent == QUARANTINE_DIR.resolve():
        dest = UPLOAD_DIR / f"{item.scan_id}.bin"
        q_path.replace(dest)
        item.quarantine_path = str(dest)

    item.status = "Restored"
    item.approval_status = "Approved"
    item.approved_by = admin.username
    if item.scan:
        if item.scan.verdict in ("Suspicious", "Uncertain"):
            item.scan.verdict = "Benign"
        item.scan.response_action = f"Approved Safe & Restored by {admin.username}"
        if item.scan.incident and item.scan.incident.status in ("Open", "Reviewing"):
            item.scan.incident.status = "FalsePositive"
            item.scan.incident.reviewed_by = admin.username
    _log_audit(db, admin.username, "QUARANTINE_RESTORE", "Quarantine", str(item_id))
    db.commit()
    return {"id": item.id, "status": item.status, "approved_by": admin.username}


@app.post("/api/quarantine/{item_id}/delete")
def delete_quarantine(
    item_id: int,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    item = db.query(QuarantineItem).filter(QuarantineItem.id == item_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="Quarantine item not found")

    q_path = Path(item.quarantine_path).resolve()
    if q_path.exists() and QUARANTINE_DIR.resolve() in q_path.parents:
        q_path.unlink()

    item.status = "Deleted"
    item.approval_status = "Approved"
    item.approved_by = admin.username
    if item.scan:
        item.scan.response_action = f"Permanently Deleted by {admin.username}"
        if item.scan.incident and item.scan.incident.status in ("Open", "Reviewing"):
            item.scan.incident.status = "Resolved"
            item.scan.incident.reviewed_by = admin.username
    _log_audit(db, admin.username, "QUARANTINE_DELETE", "Quarantine", str(item_id))
    db.commit()
    return {"id": item.id, "status": item.status, "approved_by": admin.username}


def _validate_sha256(raw_sha: str) -> str:
    sha = raw_sha.strip().lower()
    if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
        raise HTTPException(status_code=400, detail="Valid 64-char SHA-256 hex digest required")
    return sha


def _serialize_blocklist_rows(db: Session, rows: list[HashBlocklist]) -> list[dict]:
    shas = [b.sha256 for b in rows]
    name_map: dict[str, str] = {}
    if shas:
        for scan in (
            db.query(ScanRecord.sha256, ScanRecord.filename)
            .filter(ScanRecord.sha256.in_(shas))
            .order_by(desc(ScanRecord.created_at))
            .all()
        ):
            name_map.setdefault(scan[0], scan[1])
    return [
        {
            "id": b.id,
            "sha256": b.sha256,
            "filename": name_map.get(b.sha256),
            "reason": b.reason,
            "added_by": b.added_by,
            "is_active": bool(b.is_active),
            "created_at": b.created_at.isoformat(),
        }
        for b in rows
    ]


def _block_sha_for_actor(db: Session, actor: User, raw_sha: str, reason: str, audit_action: str) -> dict:
    sha = _validate_sha256(raw_sha)
    _upsert_blocklist(db, sha256=sha, reason=reason.strip() or f"Blocked by {actor.username}", added_by=actor.username)
    _log_audit(db, actor.username, audit_action, "Hash", sha)
    db.commit()
    return {"sha256": sha, "status": "blocked"}


async def _block_file_for_actor(db: Session, actor: User, file: UploadFile, reason: str, audit_action: str) -> dict:
    raw_name = Path(file.filename or "file.bin").name[:255]
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Selected file is empty.")
    sha = hashlib.sha256(data).hexdigest()
    clean_reason = reason.strip() or f"Blocked by {actor.username}"
    _upsert_blocklist(db, sha256=sha, reason=f"{clean_reason} ({raw_name})", added_by=actor.username)
    _log_audit(db, actor.username, audit_action, "File", raw_name, details={"sha256": sha})
    db.commit()
    return {"sha256": sha, "filename": raw_name, "status": "blocked"}


def _unblock_sha_for_actor(db: Session, actor: User, raw_sha: str, audit_action: str) -> dict:
    sha = _validate_sha256(raw_sha)
    entry = db.query(HashBlocklist).filter(HashBlocklist.sha256 == sha).first()
    if not entry or not entry.is_active:
        return {"sha256": sha, "status": "unblocked"}
    entry.is_active = False
    _log_audit(db, actor.username, audit_action, "Hash", sha)
    db.commit()
    return {"sha256": sha, "status": "unblocked"}


def _set_entry_active_for_actor(
    db: Session,
    actor: User,
    entry_id: int,
    active: bool,
    audit_action: str,
    require_owner: bool = False,
) -> dict:
    entry = db.query(HashBlocklist).filter(HashBlocklist.id == entry_id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Blocklist entry not found")
    if require_owner and actor.role != "admin" and entry.added_by != actor.username:
        scanned_by_user = (
            db.query(ScanRecord.id)
            .filter(ScanRecord.sha256 == entry.sha256, ScanRecord.uploaded_by == actor.username)
            .first()
            is not None
        )
        if not scanned_by_user:
            raise HTTPException(status_code=403, detail="Access denied")
    entry.is_active = active
    if active:
        entry.added_by = actor.username
    _log_audit(db, actor.username, audit_action, "Hash", entry.sha256)
    db.commit()
    return {"id": entry_id, "sha256": entry.sha256, "status": "blocked" if active else "unblocked"}


@app.get("/api/user/blocklist")
def list_user_blocklist(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> list[dict]:
    if user.role == "admin":
        rows = db.query(HashBlocklist).order_by(desc(HashBlocklist.is_active), desc(HashBlocklist.created_at)).all()
        return _serialize_blocklist_rows(db, rows)

    admin_shas = _active_blocked_shas(db)
    rows = (
        db.query(UserHashBlocklist)
        .filter(UserHashBlocklist.owner_username == user.username)
        .order_by(desc(UserHashBlocklist.is_active), desc(UserHashBlocklist.created_at))
        .all()
    )
    shas = [r.sha256 for r in rows]
    name_map: dict[str, str] = {}
    if shas:
        for scan in (
            db.query(ScanRecord.sha256, ScanRecord.filename)
            .filter(ScanRecord.sha256.in_(shas), ScanRecord.uploaded_by == user.username)
            .order_by(desc(ScanRecord.created_at))
            .all()
        ):
            name_map.setdefault(scan[0], scan[1])
    return [
        {
            "id": r.id,
            "sha256": r.sha256,
            "filename": r.filename or name_map.get(r.sha256),
            "reason": r.reason,
            "added_by": r.owner_username,
            "is_active": bool(r.is_active),
            "blocked_by_admin": r.sha256 in admin_shas,
            "scope": "personal",
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@app.post("/api/user/blocklist")
def user_add_blocklist(
    body: BlocklistRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    if user.role == "admin":
        return _block_sha_for_actor(db, user, body.sha256, body.reason, "BLOCKLIST_ADD")
    sha = _validate_sha256(body.sha256)
    reason = body.reason.strip() or f"Personal block by {user.username}"
    _upsert_user_blocklist(db, owner_username=user.username, sha256=sha, reason=reason)
    _log_audit(db, user.username, "USER_BLOCKLIST_ADD", "Hash", sha)
    db.commit()
    return {"sha256": sha, "status": "blocked", "scope": "personal"}


@app.post("/api/user/blocklist/file")
async def user_add_blocklist_by_file(
    file: UploadFile = File(...),
    reason: str = Form("Personal block by user"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    if user.role == "admin":
        return await _block_file_for_actor(db, user, file, reason, "BLOCKLIST_ADD_FILE")
    raw_name = Path(file.filename or "file.bin").name[:255]
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Selected file is empty.")
    sha = hashlib.sha256(data).hexdigest()
    clean_reason = reason.strip() or f"Personal block by {user.username}"
    _upsert_user_blocklist(
        db,
        owner_username=user.username,
        sha256=sha,
        filename=raw_name,
        reason=f"{clean_reason} ({raw_name})",
    )
    _log_audit(db, user.username, "USER_BLOCKLIST_ADD_FILE", "File", raw_name, details={"sha256": sha})
    db.commit()
    return {"sha256": sha, "filename": raw_name, "status": "blocked", "scope": "personal"}


@app.post("/api/user/blocklist/unblock")
def user_unblock_by_sha(
    body: UnblockShaRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    if user.role == "admin":
        return _unblock_sha_for_actor(db, user, body.sha256, "BLOCKLIST_UNBLOCK")
    sha = _validate_sha256(body.sha256)
    global_active = (
        db.query(HashBlocklist)
        .filter(HashBlocklist.sha256 == sha, HashBlocklist.is_active.is_(True))
        .first()
        is not None
    )
    entry = (
        db.query(UserHashBlocklist)
        .filter(UserHashBlocklist.owner_username == user.username, UserHashBlocklist.sha256 == sha)
        .first()
    )
    if global_active and (entry is None or not entry.is_active):
        raise HTTPException(
            status_code=403,
            detail="This file is globally blocked by the Administrator and cannot be unblocked.",
        )
    if entry and entry.is_active:
        entry.is_active = False
        _log_audit(db, user.username, "USER_BLOCKLIST_UNBLOCK", "Hash", sha)
        db.commit()
    return {
        "sha256": sha,
        "status": "unblocked" if not global_active else "blocked_by_admin",
        "blocked_by_admin": global_active,
    }


@app.post("/api/user/blocklist/{entry_id}/block")
def user_reblock_entry(
    entry_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    if user.role == "admin":
        return _set_entry_active_for_actor(db, user, entry_id, True, "BLOCKLIST_REBLOCK")
    entry = (
        db.query(UserHashBlocklist)
        .filter(UserHashBlocklist.id == entry_id, UserHashBlocklist.owner_username == user.username)
        .first()
    )
    if not entry:
        raise HTTPException(status_code=404, detail="Personal blocklist entry not found")
    entry.is_active = True
    _log_audit(db, user.username, "USER_BLOCKLIST_REBLOCK", "Hash", entry.sha256)
    db.commit()
    return {"id": entry_id, "sha256": entry.sha256, "status": "blocked", "scope": "personal"}


@app.post("/api/user/blocklist/{entry_id}/unblock")
def user_unblock_entry(
    entry_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    if user.role == "admin":
        return _set_entry_active_for_actor(db, user, entry_id, False, "BLOCKLIST_UNBLOCK")
    entry = (
        db.query(UserHashBlocklist)
        .filter(UserHashBlocklist.id == entry_id, UserHashBlocklist.owner_username == user.username)
        .first()
    )
    if not entry:
        raise HTTPException(status_code=404, detail="Personal blocklist entry not found")
    global_active = (
        db.query(HashBlocklist)
        .filter(HashBlocklist.sha256 == entry.sha256, HashBlocklist.is_active.is_(True))
        .first()
        is not None
    )
    if global_active and not entry.is_active:
        raise HTTPException(
            status_code=403,
            detail="This file is globally blocked by the Administrator and cannot be unblocked.",
        )
    entry.is_active = False
    _log_audit(db, user.username, "USER_BLOCKLIST_UNBLOCK", "Hash", entry.sha256)
    db.commit()
    return {
        "id": entry_id,
        "sha256": entry.sha256,
        "status": "unblocked" if not global_active else "blocked_by_admin",
        "blocked_by_admin": global_active,
    }


@app.get("/api/blocklist")
def list_blocklist(
    include_inactive: bool = False,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[dict]:
    _ = admin
    q = db.query(HashBlocklist)
    if not include_inactive:
        q = q.filter(HashBlocklist.is_active.is_(True))
    rows = q.order_by(desc(HashBlocklist.is_active), desc(HashBlocklist.created_at)).all()
    return _serialize_blocklist_rows(db, rows)


@app.post("/api/blocklist")
def add_blocklist(
    body: BlocklistRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    return _block_sha_for_actor(db, admin, body.sha256, body.reason, "BLOCKLIST_ADD")


@app.post("/api/blocklist/file")
async def add_blocklist_by_file(
    file: UploadFile = File(...),
    reason: str = Form("Blocked manually by admin"),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    return await _block_file_for_actor(db, admin, file, reason, "BLOCKLIST_ADD_FILE")


@app.post("/api/blocklist/unblock")
def unblock_by_sha(
    body: UnblockShaRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    return _unblock_sha_for_actor(db, admin, body.sha256, "BLOCKLIST_UNBLOCK")


@app.post("/api/blocklist/{entry_id}/block")
def reblock_entry(
    entry_id: int,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    return _set_entry_active_for_actor(db, admin, entry_id, True, "BLOCKLIST_REBLOCK")


@app.post("/api/blocklist/{entry_id}/unblock")
def unblock_entry(
    entry_id: int,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    return _set_entry_active_for_actor(db, admin, entry_id, False, "BLOCKLIST_UNBLOCK")


@app.delete("/api/blocklist/{entry_id}")
def remove_blocklist(
    entry_id: int,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    res = _set_entry_active_for_actor(db, admin, entry_id, False, "BLOCKLIST_REMOVE")
    return {"id": res["id"], "status": "removed"}


@app.get("/api/audit")
def list_audit(admin: User = Depends(require_admin), db: Session = Depends(get_db)) -> list[dict]:
    _ = admin
    logs = db.query(AuditLog).order_by(desc(AuditLog.created_at)).limit(100).all()
    return [
        {
            "id": a.id,
            "actor": a.actor,
            "action": a.action,
            "target_type": a.target_type,
            "target_id": a.target_id,
            "outcome": a.outcome,
            "details": a.details,
            "created_at": a.created_at.isoformat(),
        }
        for a in logs
    ]


@app.get("/api/admin/users")
def list_users_admin(admin: User = Depends(require_admin), db: Session = Depends(get_db)) -> list[dict]:
    _ = admin
    users = db.query(User).order_by(desc(User.last_login_at), User.created_at).all()
    return [_user_profile_dict(u, db) for u in users]
