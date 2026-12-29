import os
import sqlite3
from pathlib import Path
from datetime import datetime

def app_data_dir():
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home()))
    elif os.environ.get("XDG_DATA_HOME"):
        base = Path(os.environ["XDG_DATA_HOME"])
    else:
        base = Path.home() / ".local" / "share"
    path = base / "CyberShield"
    path.mkdir(parents=True, exist_ok=True)
    return path

APP_DATA_DIR = app_data_dir()
DATABASE_PATH = APP_DATA_DIR / "activity.db"

def connection():
    db = sqlite3.connect(DATABASE_PATH, timeout=10)
    db.execute("PRAGMA journal_mode=WAL")
    return db

def initialize():
    with connection() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS operations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation TEXT NOT NULL CHECK(operation IN ('ENCRYPTION','DECRYPTION')),
                filename TEXT NOT NULL,
                output_path TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)

def record_operation(operation, filename, output_path):
    if operation not in ("ENCRYPTION", "DECRYPTION"):
        raise ValueError("Invalid operation")
    timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
    with connection() as db:
        db.execute(
            "INSERT INTO operations(operation,filename,output_path,timestamp) VALUES(?,?,?,?)",
            (operation, filename, str(output_path), timestamp)
        )

def get_dashboard_stats():
    with connection() as db:
        row = db.execute("""
            SELECT
              SUM(CASE WHEN operation='ENCRYPTION' THEN 1 ELSE 0 END),
              SUM(CASE WHEN operation='DECRYPTION' THEN 1 ELSE 0 END),
              COUNT(*)
            FROM operations
        """).fetchone()
    return {"encrypted": row[0] or 0, "decrypted": row[1] or 0, "total_operations": row[2] or 0}

def get_recent_activity(limit=20):
    limit = max(1, min(int(limit), 100))
    with connection() as db:
        rows = db.execute(
            "SELECT operation,filename,output_path,timestamp FROM operations ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()
    return [
        {"operation": r[0], "filename": r[1], "output_path": r[2], "timestamp": r[3]}
        for r in rows
    ]

initialize()
