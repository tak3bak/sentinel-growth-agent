from __future__ import annotations

import json
import sqlite3
from typing import Any, Callable, Iterable

from .db import connect_db, get_table_columns


def ensure_ai_posture_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_posture_audits (
            domain TEXT PRIMARY KEY,
            scanned_at TEXT NOT NULL,
            finding_count INTEGER NOT NULL,
            highest_severity TEXT,
            outreach_bullets_json TEXT NOT NULL,
            raw_result_json TEXT NOT NULL
        )
        """
    )
    existing = get_table_columns(conn, "ai_posture_audits")
    migrations = {
        "schema_drift_score": "INTEGER DEFAULT 0",
        "schema_hash": "TEXT DEFAULT ''",
        "auth_scoping_flags": "TEXT DEFAULT '[]'",
        "sandbox_exposure_flags": "TEXT DEFAULT '[]'",
        "mcp_findings_json": "TEXT DEFAULT '{}'",
    }
    for col_name, col_def in migrations.items():
        if col_name not in existing:
            conn.execute(f"ALTER TABLE ai_posture_audits ADD COLUMN {col_name} {col_def}")


def load_previous_schema_hashes(
    db_path: str | None,
    normalizer: Callable[[str], str],
) -> dict[str, str]:
    if not db_path:
        return {}
    try:
        conn = connect_db(db_path)
        try:
            ensure_ai_posture_schema(conn)
            rows = conn.execute(
                "SELECT domain, schema_hash FROM ai_posture_audits "
                "WHERE schema_hash IS NOT NULL AND schema_hash != ''"
            ).fetchall()
            return {normalizer(str(r[0])): str(r[1]) for r in rows if r[0] and r[1]}
        finally:
            conn.close()
    except Exception:
        return {}


def save_results_to_sqlite(db_path: str, results: Iterable[Any]) -> None:
    conn = connect_db(db_path)
    try:
        ensure_ai_posture_schema(conn)
        rank = {"high": 0, "medium": 1, "low": 2}
        for res in results:
            highest = None
            if res.findings:
                highest = min((f.severity for f in res.findings), key=lambda s: rank.get(s, 9))
            conn.execute(
                """
                INSERT INTO ai_posture_audits
                    (
                        domain,
                        scanned_at,
                        finding_count,
                        highest_severity,
                        outreach_bullets_json,
                        raw_result_json,
                        schema_drift_score,
                        schema_hash,
                        auth_scoping_flags,
                        sandbox_exposure_flags,
                        mcp_findings_json
                    )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    scanned_at=excluded.scanned_at,
                    finding_count=excluded.finding_count,
                    highest_severity=excluded.highest_severity,
                    outreach_bullets_json=excluded.outreach_bullets_json,
                    raw_result_json=excluded.raw_result_json,
                    schema_drift_score=excluded.schema_drift_score,
                    schema_hash=excluded.schema_hash,
                    auth_scoping_flags=excluded.auth_scoping_flags,
                    sandbox_exposure_flags=excluded.sandbox_exposure_flags,
                    mcp_findings_json=excluded.mcp_findings_json
                """,
                (
                    res.domain,
                    res.scanned_at,
                    len(res.findings),
                    highest,
                    json.dumps(res.outreach_bullets()),
                    res.to_json(),
                    res.schema_drift_score,
                    res.schema_hash,
                    json.dumps(res.auth_scoping_flags),
                    json.dumps(res.sandbox_exposure_flags),
                    json.dumps(res.mcp_posture_summary()),
                ),
            )
        conn.commit()
    finally:
        conn.close()
