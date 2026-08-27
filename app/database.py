import hashlib
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

DB_PATH = Path(os.environ.get("DB_PATH", Path(__file__).parent.parent / "piiguard.db"))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

PLAN_LIMITS = {
    "free": 100,        # calls per day
    "starter": 5_000,   # calls per day
    "pro": 50_000,      # calls per day
    "enterprise": None, # unlimited (billed on usage)
}


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@contextmanager
def get_db():
    conn = _connect()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_db() as db:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS api_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key_hash TEXT UNIQUE NOT NULL,
                key_prefix TEXT NOT NULL,
                owner_email TEXT NOT NULL,
                plan TEXT NOT NULL DEFAULT 'free',
                created_at INTEGER NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS usage (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key_id INTEGER NOT NULL,
                day TEXT NOT NULL,
                call_count INTEGER NOT NULL DEFAULT 0,
                UNIQUE(key_id, day),
                FOREIGN KEY(key_id) REFERENCES api_keys(id)
            )
            """
        )


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode()).hexdigest()


def create_api_key(owner_email: str, plan: str = "free") -> str:
    raw_key = "pg_" + secrets.token_urlsafe(32)
    key_hash = _hash_key(raw_key)
    prefix = raw_key[:10]
    with get_db() as db:
        db.execute(
            "INSERT INTO api_keys (key_hash, key_prefix, owner_email, plan, created_at) VALUES (?, ?, ?, ?, ?)",
            (key_hash, prefix, owner_email, plan, int(time.time())),
        )
    return raw_key


def lookup_key(raw_key: str):
    key_hash = _hash_key(raw_key)
    with get_db() as db:
        row = db.execute(
            "SELECT * FROM api_keys WHERE key_hash = ? AND active = 1", (key_hash,)
        ).fetchone()
    return row


def record_usage(key_id: int) -> int:
    """Increments today's call count for this key and returns the new total."""
    day = time.strftime("%Y-%m-%d", time.gmtime())
    with get_db() as db:
        db.execute(
            """
            INSERT INTO usage (key_id, day, call_count) VALUES (?, ?, 1)
            ON CONFLICT(key_id, day) DO UPDATE SET call_count = call_count + 1
            """,
            (key_id, day),
        )
        row = db.execute(
            "SELECT call_count FROM usage WHERE key_id = ? AND day = ?", (key_id, day)
        ).fetchone()
    return row["call_count"]


def get_usage_today(key_id: int) -> int:
    day = time.strftime("%Y-%m-%d", time.gmtime())
    with get_db() as db:
        row = db.execute(
            "SELECT call_count FROM usage WHERE key_id = ? AND day = ?", (key_id, day)
        ).fetchone()
    return row["call_count"] if row else 0
