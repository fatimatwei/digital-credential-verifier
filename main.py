import hashlib
import hmac
import json
import os
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

from database import get_connection, init_db
from verifier import reason_message, verify_credential_url
from dotenv import load_dotenv

load_dotenv()

ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]
ADMIN_SECRET = os.environ["ADMIN_SECRET"]
TOKEN_TTL_SECONDS = 60 * 60 * 12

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

    if not hmac.compare_digest(sig, expected_sig) or username != ADMIN_USERNAME:
        raise HTTPException(status_code=401, detail="Invalid admin token")

    return username


def require_admin(authorization: str | None = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Admin authentication required")
    token = authorization.removeprefix("Bearer ").strip()
    return _verify_admin_token(token)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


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
    valid_user = hmac.compare_digest(payload.username.strip(), ADMIN_USERNAME)
    valid_pass = hmac.compare_digest(payload.password, ADMIN_PASSWORD)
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
    conn = get_connection()
    count = conn.execute("SELECT COUNT(*) FROM submissions").fetchone()[0]
    conn.close()
    return {"status": "ok", "database": "connected", "total_submissions": count}


@app.get("/api/submissions")
def list_submissions(_admin: str = Depends(require_admin)):
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM submissions ORDER BY id DESC"
    ).fetchall()
    conn.close()
    return [dict(row) for row in rows]


@app.get("/api/submissions/{submission_id}")
def get_submission(submission_id: int, _admin: str = Depends(require_admin)):
    conn = get_connection()
    row = conn.execute(
        "SELECT * FROM submissions WHERE id = ?", (submission_id,)
    ).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Submission not found")
    return dict(row)


@app.get("/api/submissions/{submission_id}/logs")
def get_submission_logs(submission_id: int, _admin: str = Depends(require_admin)):
    conn = get_connection()
    exists = conn.execute(
        "SELECT id FROM submissions WHERE id = ?", (submission_id,)
    ).fetchone()
    if not exists:
        conn.close()
        raise HTTPException(status_code=404, detail="Submission not found")

    logs = conn.execute(
        "SELECT * FROM audit_logs WHERE submission_id = ? ORDER BY id ASC",
        (submission_id,),
    ).fetchall()
    conn.close()
    return [dict(log) for log in logs]


@app.patch("/api/submissions/{submission_id}/status")
def update_submission_status(
    submission_id: int,
    payload: StatusUpdateRequest,
    _admin: str = Depends(require_admin),
):
    conn = get_connection()
    existing = conn.execute(
        "SELECT * FROM submissions WHERE id = ?", (submission_id,)
    ).fetchone()
    if not existing:
        conn.close()
        raise HTTPException(status_code=404, detail="Submission not found")

    new_flag_reason = None if payload.status == "Verified" else (existing["flag_reason"] or "MANUAL_REVIEW")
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
        conn.close()
        raise HTTPException(
            status_code=409,
            detail="Another submission is already marked Verified for this provider and credential_id.",
        )

    updated = conn.execute(
        "SELECT * FROM submissions WHERE id = ?", (submission_id,)
    ).fetchone()
    conn.close()
    return dict(updated)


def _insert_submission(conn, payload, result, status, flag_reason) -> int:
    cur = conn.execute(
        """
        INSERT INTO submissions (
            student_id, student_name, verification_url, provider,
            credential_id, claimed_issuer, official_title, official_issuer,
            official_recipient, issued_date, expires_date, name_similarity,
            status, flag_reason, raw_payload
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            payload.student_id.strip(),
            payload.student_name.strip(),
            payload.verification_url.strip(),
            result["provider"],
            result["credential_id"],
            payload.claimed_issuer,
            result["official_title"],
            result["official_issuer"],
            result["official_recipient"],
            result["issued_date"],
            result["expires_date"],
            result["name_similarity"],
            status,
            flag_reason,
            json.dumps(result["raw_payload"], ensure_ascii=False),
        ),
    )
    return cur.lastrowid


@app.post("/api/verify")
async def create_and_verify(payload: VerifyRequest):
    result = await verify_credential_url(
        url=payload.verification_url,
        student_name=payload.student_name,
    )

    conn = get_connection()
    try:
        with conn:
            submission_id = _insert_submission(
                conn, payload, result, result["status"], result["flag_reason"]
            )
            summary = (
                "Verified match."
                if result["status"] == "Verified"
                else reason_message(result["flag_reason"])
            )
            conn.execute(
                "INSERT INTO audit_logs (submission_id, action, details) VALUES (?, ?, ?)",
                (
                    submission_id,
                    "AUTO_VERIFY",
                    f"status={result['status']} · {summary}",
                ),
            )
    except sqlite3.IntegrityError:
        with conn:
            submission_id = _insert_submission(
                conn, payload, result, "Flagged", "DUPLICATE_VERIFIED_CREDENTIAL"
            )
            conn.execute(
                "INSERT INTO audit_logs (submission_id, action, details) VALUES (?, ?, ?)",
                (
                    submission_id,
                    "DUPLICATE_BLOCKED",
                    reason_message("DUPLICATE_VERIFIED_CREDENTIAL"),
                ),
            )
    finally:
        conn.close()

    return {
        "id": submission_id,
        "submitted": True,
        "message": "Submission received and queued for admin verification.",
    }