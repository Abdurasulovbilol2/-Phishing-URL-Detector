"""SQLite persistence for URL scan history."""

import os
import sqlite3
import tempfile
from pathlib import Path


if os.environ.get("VERCEL"):
    DATABASE_PATH = Path(tempfile.gettempdir()) / "scan_history.db"
else:
    DATABASE_PATH = Path(__file__).with_name("scan_history.db")


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialise_database():
    with get_connection() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                score INTEGER NOT NULL,
                classification TEXT NOT NULL,
                scanned_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )


def add_scan(url, score, classification):
    with get_connection() as connection:
        cursor = connection.execute(
            "INSERT INTO scans (url, score, classification) VALUES (?, ?, ?)",
            (url, score, classification),
        )
        return cursor.lastrowid


def get_scans(limit=None):
    query = "SELECT id, url, score, classification, scanned_at FROM scans ORDER BY id DESC"
    parameters = ()
    if limit is not None:
        query += " LIMIT ?"
        parameters = (limit,)
    with get_connection() as connection:
        return [dict(row) for row in connection.execute(query, parameters).fetchall()]


def delete_scan(scan_id):
    with get_connection() as connection:
        connection.execute("DELETE FROM scans WHERE id = ?", (scan_id,))


def get_dashboard_stats():
    with get_connection() as connection:
        total = connection.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        low = connection.execute("SELECT COUNT(*) FROM scans WHERE classification = 'Low Risk'").fetchone()[0]
        medium = connection.execute("SELECT COUNT(*) FROM scans WHERE classification = 'Medium Risk'").fetchone()[0]
        high = connection.execute("SELECT COUNT(*) FROM scans WHERE classification = 'High Risk'").fetchone()[0]
    return {"total": total, "low": low, "medium": medium, "high": high}
