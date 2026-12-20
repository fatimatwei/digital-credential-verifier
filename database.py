import os
import sqlite3
from pathlib import Path

DB_PATH = Path(
    os.getenv("VERIFICATION_DB_PATH", Path(__file__).parent / "verification.db")
)

def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db() -> None:
    conn = get_connection()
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
    conn.close()