#!/usr/bin/env python3
"""Tiny SQLite store for breach-check history (optional)."""
import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "breaches.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS checks (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               domain TEXT, source TEXT, breach_count INTEGER,
               total_affected INTEGER, created_at TEXT, result_json TEXT)"""
    )
    conn.commit()
    return conn


def save_check(result, path=None):
    conn = get_db(path)
    cur = conn.execute(
        "INSERT INTO checks (domain, source, breach_count, total_affected,"
        " created_at, result_json) VALUES (?, ?, ?, ?, ?, ?)",
        (result["domain"], result["source"], result["breach_count"],
         result["total_affected"], result["created_at"],
         json.dumps(result)),
    )
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def list_checks(limit=20, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT id, domain, source, breach_count, total_affected, created_at"
        " FROM checks ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [{"id": r[0], "domain": r[1], "source": r[2], "breach_count": r[3],
             "total_affected": r[4], "created_at": r[5]} for r in rows]


def get_check(check_id, path=None):
    conn = get_db(path)
    row = conn.execute(
        "SELECT result_json FROM checks WHERE id = ?", (check_id,)
    ).fetchone()
    conn.close()
    if not row:
        return None
    return json.loads(row[0])
