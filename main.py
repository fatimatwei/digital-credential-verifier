import hashlib
import hmac
import json
import logging
import os
import sqlite3
import time
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

load_dotenv()

from database import get_connection, init_db
from verifier import (
    detect_provider,
    extract_credential_id,
    reason_message,
    verify_credential_url,
)


ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]
ADMIN_SECRET = os.environ["ADMIN_SECRET"]
TOKEN_TTL_SECONDS = 60 * 60 * 12

logger = logging.getLogger(__name__)

MAX_VERIFICATION_ATTEMPTS = 5
REVERIFY_COOLDOWN_SECONDS = 30

def _create_admin_token(username: str) -> str:
    exp = int(time.time()) + TOKEN_TTL_SECONDS
    payload = f"{username}:{exp}".encode("utf-8")
    sig = hmac.new(ADMIN_SECRET.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return f"{username}:{exp}:{sig}"


def _verify_admin_token(token: str) -> str:
    parts = token.split(":")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="Invalid admin token")
    username, exp_str, sig = parts
    try:
        exp = int(exp_str)
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid admin token")

    if exp < int(time.time()):
        raise HTTPException(status_code=401, detail="Admin session expired")

    expected_sig = hmac.new(
        ADMIN_SECRET.encode("utf-8"),
        f"{username}:{exp}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(sig.encode("utf-8"), expected_sig.encode("utf-8")) or username != ADMIN_USERNAME:
        raise HTTPException(status_code=401, detail="Invalid admin token")

    return username


def require_admin(authorization: str | None = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Admin authentication required")
    token = authorization.removeprefix("Bearer ").strip()
    return _verify_admin_token(token)


@contextmanager
def _db_session():
    conn = get_connection()
    try:
        yield conn
    finally:
        conn.close()

def _fetch_submission_or_404(conn, submission_id: int):
    row = conn.execute(
        "SELECT * FROM submissions WHERE id = ?",
        (submission_id,),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Submission not found")
    return row

def _recover_stuck_pending_submissions() -> None:
    with _db_session() as conn:
        stuck = conn.execute(
            "SELECT id FROM submissions WHERE status = 'Pending'"
        ).fetchall()
        if not stuck:
            return

        reason = "VERIFICATION_INTERRUPTED"
        with conn:
            for row in stuck:
                conn.execute(
                    """
                    UPDATE submissions
                    SET status = 'Flagged',
                        flag_reason = CASE
                            WHEN flag_reason IS NULL OR flag_reason = '' THEN ?
                            WHEN instr(flag_reason, ?) > 0 THEN flag_reason
                            ELSE flag_reason || ',' || ?
                        END
                    WHERE id = ?
                    """,
                    (reason, reason, reason, row["id"]),
                )
                conn.execute(
                    "INSERT INTO audit_logs (submission_id, action, details) VALUES (?, ?, ?)",
                    (
                        row["id"],
                        "VERIFICATION_INTERRUPTED",
                        "Marked Flagged on startup because a previous background verification did not finish.",
                    ),
                )

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    _recover_stuck_pending_submissions()
    try:
        yield
    finally:
        close_verifier = getattr(verify_credential_url, "__shutdown__", None)
        if callable(close_verifier):
            await close_verifier()

app = FastAPI(
    title="Digital Credential Verifier API",
    version="0.4.0",
    lifespan=lifespan,
)

allowed_origins_raw = os.getenv("ALLOWED_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000")
allowed_origins = [o.strip() for o in allowed_origins_raw.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class AdminLoginRequest(BaseModel):
    username: str
    password: str


class VerifyRequest(BaseModel):
    student_id: str
    student_name: str
    verification_url: str
    claimed_issuer: str | None = None


class StatusUpdateRequest(BaseModel):
    status: Literal["Verified", "Flagged", "Rejected"]
    note: str | None = None


@app.get("/")
def serve_frontend():
    return FileResponse(Path(__file__).parent / "index.html")


@app.post("/api/admin/login")
def admin_login(payload: AdminLoginRequest):
    valid_user = hmac.compare_digest(payload.username.strip().encode("utf-8"), ADMIN_USERNAME.encode("utf-8"))
    valid_pass = hmac.compare_digest(payload.password.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8"))
    if not (valid_user and valid_pass):
        raise HTTPException(status_code=401, detail="Invalid admin credentials")

    token = _create_admin_token(ADMIN_USERNAME)
    return {
        "access_token": token,
        "token_type": "bearer",
        "username": ADMIN_USERNAME,
        "expires_in": TOKEN_TTL_SECONDS,
    }


@app.get("/api/health")
def health_check():
    with _db_session() as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM submissions WHERE archived_at IS NULL"
        ).fetchone()[0]
    return {"status": "ok", "database": "connected", "total_submissions": count}


@app.get("/api/submissions")
def list_submissions(
    include_archived: bool = False,
    _admin: str = Depends(require_admin),
):
    with _db_session() as conn:
        if include_archived:
            rows = conn.execute(
                "SELECT * FROM submissions ORDER BY id DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM submissions WHERE archived_at IS NULL ORDER BY id DESC"
            ).fetchall()
        return [dict(row) for row in rows]
    

@app.get("/api/submissions/{submission_id}")
def get_submission(submission_id: int, _admin: str = Depends(require_admin)):
    with _db_session() as conn:
        row = _fetch_submission_or_404(conn, submission_id)
        return dict(row)


@app.get("/api/submissions/{submission_id}/logs")
def get_submission_logs(submission_id: int, _admin: str = Depends(require_admin)):
    with _db_session() as conn:
        _fetch_submission_or_404(conn, submission_id)
        logs = conn.execute(
            "SELECT * FROM audit_logs WHERE submission_id = ? ORDER BY id ASC",
            (submission_id,),
        ).fetchall()
        return [dict(log) for log in logs]


@app.patch("/api/submissions/{submission_id}/status")
def update_submission_status(
    submission_id: int,
    payload: StatusUpdateRequest,
    _admin: str = Depends(require_admin),
):
    with _db_session() as conn:
        existing = _fetch_submission_or_404(conn, submission_id)

        new_flag_reason = (
            None
            if payload.status in ("Verified", "Pending")
            else (existing["flag_reason"] or "MANUAL_REVIEW")
        )
        detail_parts = [f"status={payload.status}"]
        if payload.note and payload.note.strip():
            detail_parts.append(f"note={payload.note.strip()}")
        detail_text = " · ".join(detail_parts)

        try:
            with conn:
                conn.execute(
                    """
                    UPDATE submissions
                    SET status = ?, flag_reason = ?
                    WHERE id = ?
                    """,
                    (payload.status, new_flag_reason, submission_id),
                )
                conn.execute(
                    "INSERT INTO audit_logs (submission_id, action, details) VALUES (?, ?, ?)",
                    (submission_id, "ADMIN_STATUS_UPDATE", detail_text),
                )
        except sqlite3.IntegrityError:
            raise HTTPException(
                status_code=409,
                detail="Another submission is already marked Verified for this provider and credential_id.",
            )

        updated = _fetch_submission_or_404(conn, submission_id)
        return dict(updated)

    
@app.post("/api/submissions/{submission_id}/reverify", status_code=202)
def reverify_submission(
    submission_id: int,
    background_tasks: BackgroundTasks,
    _admin: str = Depends(require_admin),
):
    with _db_session() as conn:
        row = _fetch_submission_or_404(conn, submission_id)

        if row["archived_at"] is not None:
            raise HTTPException(
                status_code=409,
                detail="Restore the submission before re-verifying it.",
            )

        if row["status"] == "Pending":
            raise HTTPException(
                status_code=409,
                detail="Verification is already in progress.",
            )

        attempts = int(row["verification_attempts"] or 0)
        if attempts >= MAX_VERIFICATION_ATTEMPTS:
            raise HTTPException(
                status_code=429,
                detail=f"Maximum verification attempts ({MAX_VERIFICATION_ATTEMPTS}) reached.",
            )

        last_log = conn.execute(
            """
            SELECT created_at FROM audit_logs
            WHERE submission_id = ? AND action IN ('QUEUED', 'REVERIFY_QUEUED', 'AUTO_VERIFY')
            ORDER BY id DESC LIMIT 1
            """,
            (submission_id,),
        ).fetchone()
        if last_log and last_log["created_at"]:
            from datetime import datetime, timezone

            raw_ts = str(last_log["created_at"]).strip().replace(" ", "T")
            dt = datetime.fromisoformat(raw_ts.removesuffix("Z"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            elapsed = (datetime.now(timezone.utc) - dt).total_seconds()
            if elapsed < REVERIFY_COOLDOWN_SECONDS:
                raise HTTPException(
                    status_code=429,
                    detail="Please wait a moment before re-verifying this submission again.",
                )

        with conn:
            conn.execute(
                "UPDATE submissions SET status = 'Pending' WHERE id = ?",
                (submission_id,),
            )
            conn.execute(
                "INSERT INTO audit_logs (submission_id, action, details) VALUES (?, ?, ?)",
                (
                    submission_id,
                    "REVERIFY_QUEUED",
                    f"Queued manual re-verification (attempt {attempts + 1}/{MAX_VERIFICATION_ATTEMPTS}).",
                ),
            )

    background_tasks.add_task(
        _run_verification_background,
        submission_id,
        row["verification_url"],
        row["student_name"],
    )

    return {"id": submission_id, "status": "Pending", "queued": True}


@app.post("/api/submissions/{submission_id}/archive")
def archive_submission(submission_id: int, _admin: str = Depends(require_admin)):
    with _db_session() as conn:
        row = _fetch_submission_or_404(conn, submission_id)
        if row["archived_at"] is None:
            with conn:
                conn.execute(
                    "UPDATE submissions SET archived_at = CURRENT_TIMESTAMP WHERE id = ?",
                    (submission_id,),
                )
                conn.execute(
                    "INSERT INTO audit_logs (submission_id, action, details) VALUES (?, ?, ?)",
                    (submission_id, "ARCHIVED", "Submission archived by admin."),
                )
        updated = _fetch_submission_or_404(conn, submission_id)
        return dict(updated)


@app.post("/api/submissions/{submission_id}/restore")
def restore_submission(submission_id: int, _admin: str = Depends(require_admin)):
    with _db_session() as conn:
        row = _fetch_submission_or_404(conn, submission_id)
        if row["archived_at"] is not None:
            with conn:
                conn.execute(
                    "UPDATE submissions SET archived_at = NULL WHERE id = ?",
                    (submission_id,),
                )
                conn.execute(
                    "INSERT INTO audit_logs (submission_id, action, details) VALUES (?, ?, ?)",
                    (submission_id, "RESTORED", "Submission restored from archive by admin."),
                )
        updated = _fetch_submission_or_404(conn, submission_id)
        return dict(updated)

    
def _insert_pending_submission(
    conn,
    payload: VerifyRequest,
    provider: str,
    credential_id: str | None,
) -> int:
    cur = conn.execute(
        """
        INSERT INTO submissions (
            student_id, student_name, verification_url, provider,
            credential_id, claimed_issuer, status, flag_reason, raw_payload
        )
        VALUES (?, ?, ?, ?, ?, ?, 'Pending', NULL, ?)
        """,
        (
            payload.student_id.strip(),
            payload.student_name.strip(),
            payload.verification_url.strip(),
            provider,
            credential_id,
            payload.claimed_issuer,
            json.dumps({"queued": True}, ensure_ascii=False),
        ),
    )
    return cur.lastrowid


async def _run_verification_background(submission_id: int, url: str, student_name: str) -> None:
    with _db_session() as conn:
        row = conn.execute(
            "SELECT id FROM submissions WHERE id = ?",
            (submission_id,),
        ).fetchone()
        if not row:
            return
        with conn:
            conn.execute(
                """
                UPDATE submissions
                SET verification_attempts = COALESCE(verification_attempts, 0) + 1
                WHERE id = ?
                """,
                (submission_id,),
            )

    try:
        result = await verify_credential_url(url=url, student_name=student_name)
    except Exception:
        logger.exception("Verification failed for submission %s", submission_id)
        with _db_session() as conn:
            with conn:
                cur = conn.execute(
                    "UPDATE submissions SET status = 'Flagged', flag_reason = 'VERIFICATION_ERROR' "
                    "WHERE id = ? AND status = 'Pending'",
                    (submission_id,),
                )
                if cur.rowcount:
                    conn.execute(
                        "INSERT INTO audit_logs (submission_id, action, details) VALUES (?, ?, ?)",
                        (submission_id, "AUTO_VERIFY", f"status=Flagged · {reason_message('VERIFICATION_ERROR')}"),
                    )
        return

    with _db_session() as conn:
        try:
            with conn:
                cur = conn.execute(
                    """
                    UPDATE submissions
                    SET provider = ?, credential_id = ?, official_title = ?,
                        official_issuer = ?, official_recipient = ?, issued_date = ?,
                        expires_date = ?, name_similarity = ?, status = ?,
                        flag_reason = ?, raw_payload = ?
                    WHERE id = ? AND status = 'Pending'
                    """,
                    (
                        result["provider"],
                        result["credential_id"],
                        result["official_title"],
                        result["official_issuer"],
                        result["official_recipient"],
                        result["issued_date"],
                        result["expires_date"],
                        result["name_similarity"],
                        result["status"],
                        result["flag_reason"],
                        json.dumps(result["raw_payload"], ensure_ascii=False),
                        submission_id,
                    ),
                )
                if not cur.rowcount:
                    return  # an admin already decided this one
                summary = (
                    "Verified match."
                    if result["status"] == "Verified"
                    else reason_message(result["flag_reason"])
                )
                conn.execute(
                    "INSERT INTO audit_logs (submission_id, action, details) VALUES (?, ?, ?)",
                    (submission_id, "AUTO_VERIFY", f"status={result['status']} · {summary}"),
                )
        except sqlite3.IntegrityError:
            with conn:
                cur = conn.execute(
                    """
                    UPDATE submissions
                    SET provider = ?, credential_id = ?, official_title = ?,
                        official_issuer = ?, official_recipient = ?, issued_date = ?,
                        expires_date = ?, name_similarity = ?, status = 'Flagged',
                        flag_reason = 'DUPLICATE_VERIFIED_CREDENTIAL', raw_payload = ?
                    WHERE id = ? AND status = 'Pending'
                    """,
                    (
                        result["provider"],
                        result["credential_id"],
                        result["official_title"],
                        result["official_issuer"],
                        result["official_recipient"],
                        result["issued_date"],
                        result["expires_date"],
                        result["name_similarity"],
                        json.dumps(result["raw_payload"], ensure_ascii=False),
                        submission_id,
                    ),
                )
                if not cur.rowcount:
                    return
                conn.execute(
                    "INSERT INTO audit_logs (submission_id, action, details) VALUES (?, ?, ?)",
                    (
                        submission_id,
                        "DUPLICATE_BLOCKED",
                        reason_message("DUPLICATE_VERIFIED_CREDENTIAL"),
                    ),
                )


@app.post("/api/verify", status_code=202)
async def create_and_verify(payload: VerifyRequest, background_tasks: BackgroundTasks):
    url = payload.verification_url.strip()
    provider = detect_provider(url) if url else "invalid"
    credential_id = extract_credential_id(url, provider) if provider != "invalid" else None

    with _db_session() as conn:
        with conn:
            submission_id = _insert_pending_submission(conn, payload, provider, credential_id)
            conn.execute(
                "INSERT INTO audit_logs (submission_id, action, details) VALUES (?, ?, ?)",
                (submission_id, "QUEUED", "Queued for background verification."),
            )

    background_tasks.add_task(
        _run_verification_background,
        submission_id,
        url,
        payload.student_name.strip(),
    )

    return {
        "id": submission_id,
        "status": "Pending",
        "submitted": True,
        "message": "Submission received and queued for background verification.",
    }