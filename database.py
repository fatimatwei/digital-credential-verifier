import os
import sqlite3
from pathlib import Path


def _resolve_db_path() -> Path:
    configured = os.getenv("VERIFICATION_DB_PATH", "").strip()
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parent / "verification.db"


DB_PATH = _resolve_db_path()


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def _ensure_columns(conn: sqlite3.Connection) -> None:
    existing_cols = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(submissions)").fetchall()
    }
    if "verification_attempts" not in existing_cols:
        conn.execute(
            "ALTER TABLE submissions ADD COLUMN verification_attempts INTEGER NOT NULL DEFAULT 0"
        )
    if "archived_at" not in existing_cols:
        conn.execute(
            "ALTER TABLE submissions ADD COLUMN archived_at TEXT DEFAULT NULL"
        )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_submissions_archived_at ON submissions (archived_at)"
    )


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = get_connection()
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        with conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS submissions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    student_id TEXT NOT NULL,
                    student_name TEXT NOT NULL,
                    verification_url TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    credential_id TEXT,
                    claimed_issuer TEXT,
                    official_title TEXT,
                    official_issuer TEXT,
                    official_recipient TEXT,
                    issued_date TEXT,
                    expires_date TEXT,
                    name_similarity REAL,
                    status TEXT NOT NULL,
                    flag_reason TEXT,
                    raw_payload TEXT,
                    verification_attempts INTEGER NOT NULL DEFAULT 0,
                    archived_at TEXT DEFAULT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_verified_credential
                ON submissions (provider, credential_id)
                WHERE status = 'Verified' AND credential_id IS NOT NULL;

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    submission_id INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    details TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (submission_id) REFERENCES submissions(id) ON DELETE CASCADE
                );
                """
            )
            _ensure_columns(conn)
    finally:
        conn.close()