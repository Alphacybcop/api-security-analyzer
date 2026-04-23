#!/usr/bin/env python3

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from src.core.models import TestMode, TestResult

DEFAULT_DB = "apisec_results.db"


def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path: str = DEFAULT_DB) -> None:
    """Create the database and findings table if they don't exist."""
    with _connect(path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT    NOT NULL,
                mode      TEXT    NOT NULL,
                endpoint  TEXT    NOT NULL,
                method    TEXT    NOT NULL,
                param     TEXT,
                payload   TEXT,
                finding   TEXT    NOT NULL,
                severity  TEXT,
                passed    INTEGER NOT NULL,
                message   TEXT
            )
        """)


def save_results(
    results: List[TestResult],
    *,
    mode: TestMode,
    endpoint: str,
    method: str,
    path: str = DEFAULT_DB,
) -> None:
    """Persist a list of TestResult objects to the database."""
    if not results:
        return

    ts = datetime.now(timezone.utc).isoformat()
    rows = []

    for r in results:
        d = r.details or {}
        rows.append(
            (
                ts,
                mode.value,
                endpoint,
                method,
                d.get("param"),
                d.get("payload"),
                r.test_name,
                d.get("severity"),
                int(r.passed),
                r.message,
            )
        )

    with _connect(path) as conn:
        conn.executemany(
            """INSERT INTO findings
               (timestamp, mode, endpoint, method, param, payload,
                finding, severity, passed, message)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            rows,
        )


def query_findings(
    path: str = DEFAULT_DB,
    *,
    mode: Optional[str] = None,
    endpoint: Optional[str] = None,
    limit: int = 100,
) -> List[dict]:
    """Return recent findings, optionally filtered by mode or endpoint."""
    if not Path(path).exists():
        return []

    conditions = []
    params: list = []
    if mode:
        conditions.append("mode = ?")
        params.append(mode)
    if endpoint:
        conditions.append("endpoint = ?")
        params.append(endpoint)

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    params.append(limit)

    with _connect(path) as conn:
        rows = conn.execute(
            f"SELECT * FROM findings {where} ORDER BY id DESC LIMIT ?", params
        ).fetchall()
    return [dict(r) for r in rows]
