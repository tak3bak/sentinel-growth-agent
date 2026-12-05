#!/usr/bin/env python3
"""Batch-dispatch Nomadik Security Sentinel drafts from leads.db via Brevo."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ENGINE_DIR = Path.home() / "projects" / "nomadik-outreach-engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from brevo_draft_dispatcher import (  # noqa: E402
    BrevoDispatchError,
    send_draft_via_brevo,
)
from load_email_drafts import (  # noqa: E402
    DEFAULT_DRAFTS_PATH,
    EmailDraftError,
    EXPECTED_SEQUENCES,
    EXPECTED_STAGES,
    load_email_drafts,
)

DEFAULT_DB_PATH = ENGINE_DIR / "leads.db"


class BatchDispatchError(Exception):
    """Raised when leads.db schema or batch execution fails."""


def _detect_leads_table(conn: sqlite3.Connection) -> str:
    """Return 'leads' table name if present."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='leads'"
    ).fetchone()
    if not row:
        raise BatchDispatchError("Table 'leads' not found in leads.db.")
    return "leads"


def _get_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    """Return set of column names for the given table."""
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return {str(r[1]) for r in rows}


def _pick_first_column(columns: set[str], candidates: tuple[str, ...]) -> str | None:
    """Return the first matching column name from candidates."""
    for col in candidates:
        if col in columns:
            return col
    return None


def _ensure_outreach_log_table(conn: sqlite3.Connection) -> None:
    """Create a lightweight audit log table if not already present."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sentinel_draft_dispatches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            lead_rowid INTEGER,
            email TEXT NOT NULL,
            sequence_name TEXT NOT NULL,
            stage_name TEXT NOT NULL,
            mode TEXT NOT NULL,
            status_code INTEGER,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()


def _fetch_already_dispatched(
    conn: sqlite3.Connection,
    sequence: str,
    stage: str,
) -> tuple[set[int], set[str]]:
    """Return rowids and normalized emails already logged for sequence + stage."""
    rows = conn.execute(
        """
        SELECT lead_rowid, email
        FROM sentinel_draft_dispatches
        WHERE sequence_name = ? AND stage_name = ?
        """,
        (sequence, stage),
    ).fetchall()

    seen_rowids: set[int] = set()
    seen_emails: set[str] = set()
    for row in rows:
        lead_rowid = row[0]
        email_val = row[1]
        if lead_rowid is not None:
            try:
                seen_rowids.add(int(lead_rowid))
            except (TypeError, ValueError):
                pass
        if isinstance(email_val, str) and email_val.strip():
            seen_emails.add(email_val.strip().lower())

    return seen_rowids, seen_emails


def fetch_candidate_leads(
    db_path: Path | str,
    sequence: str,
    stage: str,
    limit: int = 10,
    status_filter: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Query candidate leads from SQLite, skipping rows already in sentinel_draft_dispatches."""
    path = Path(db_path).expanduser()
    if not path.is_file():
        raise BatchDispatchError(f"Database file not found: {path}")

    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    try:
        table = _detect_leads_table(conn)
        _ensure_outreach_log_table(conn)
        cols = _get_columns(conn, table)

        email_col = _pick_first_column(
            cols, ("email", "contact_email", "lead_email", "work_email")
        )
        if not email_col:
            raise BatchDispatchError(
                f"No email column found in '{table}'. Columns: {sorted(cols)}"
            )

        name_col = _pick_first_column(
            cols, ("first_name", "firstname", "contact_name", "name")
        )
        company_col = _pick_first_column(
            cols, ("company", "company_name", "organization", "org", "domain")
        )
        status_col = _pick_first_column(
            cols, ("status", "outreach_status", "state")
        )

        seen_rowids, seen_emails = _fetch_already_dispatched(
            conn=conn,
            sequence=sequence,
            stage=stage,
        )

        select_parts = [
            "rowid AS _rowid",
            f"{email_col} AS _email",
            f"{name_col} AS _name" if name_col else "'' AS _name",
            f"{company_col} AS _company" if company_col else "'' AS _company",
            f"{status_col} AS _status" if status_col else "'' AS _status",
        ]

        sql = (
            f"SELECT {', '.join(select_parts)} FROM {table} "
            f"WHERE {email_col} IS NOT NULL AND TRIM({email_col}) != ''"
        )
        params: list[Any] = []

        if status_filter and status_col:
            sql += f" AND {status_col} = ?"
            params.append(status_filter)

        sql += " ORDER BY rowid ASC"
        rows = conn.execute(sql, params).fetchall()

        max_leads = max(1, int(limit))
        leads: list[dict[str, Any]] = []
        skipped_already_dispatched = 0

        for r in rows:
            rowid = int(r["_rowid"])
            email = str(r["_email"] or "").strip()
            norm_email = email.lower()

            if rowid in seen_rowids or norm_email in seen_emails:
                skipped_already_dispatched += 1
                continue

            if len(leads) >= max_leads:
                continue

            raw_name = str(r["_name"] or "").strip()
            first_name = raw_name.split()[0] if raw_name else ""
            leads.append(
                {
                    "rowid": rowid,
                    "email": email,
                    "first_name": first_name,
                    "company": str(r["_company"] or "").strip(),
                    "status": str(r["_status"] or "").strip(),
                }
            )

        mapping: dict[str, Any] = {
            "table": table,
            "email_col": email_col,
            "name_col": name_col,
            "company_col": company_col,
            "status_col": status_col,
            "skipped_already_dispatched": skipped_already_dispatched,
        }
        return leads, mapping
    finally:
        conn.close()


def run_batch(
    db_path: Path | str,
    drafts_path: Path | str,
    sequence: str,
    stage: str,
    limit: int,
    status_filter: str | None,
    live: bool,
    mark_sent: bool,
) -> dict[str, Any]:
    """Run batch dry-run or live dispatch over un-dispatched candidate leads."""
    drafts_data = load_email_drafts(drafts_path)
    leads, mapping = fetch_candidate_leads(
        db_path=db_path,
        sequence=sequence,
        stage=stage,
        limit=limit,
        status_filter=status_filter,
    )

    conn = sqlite3.connect(str(Path(db_path).expanduser()))
    try:
        _ensure_outreach_log_table(conn)
        now_iso = datetime.now(timezone.utc).isoformat()
        results: list[dict[str, Any]] = []
        sent_count = 0
        dry_count = 0
        error_count = 0

        status_col = mapping.get("status_col")
        table = str(mapping["table"])

        for lead in leads:
            try:
                res = send_draft_via_brevo(
                    to_email=lead["email"],
                    sequence=sequence,
                    stage=stage,
                    first_name=lead["first_name"] or None,
                    company=lead["company"] or None,
                    drafts_data=drafts_data,
                    dry_run=not live,
                )
                if live:
                    sent_count += 1
                    status_code = int(res.get("status_code") or 200)
                    conn.execute(
                        """
                        INSERT INTO sentinel_draft_dispatches
                        (lead_rowid, email, sequence_name, stage_name, mode, status_code, created_at)
                        VALUES (?, ?, ?, ?, 'live', ?, ?)
                        """,
                        (
                            lead["rowid"],
                            lead["email"],
                            sequence,
                            stage,
                            status_code,
                            now_iso,
                        ),
                    )
                    if mark_sent and status_col:
                        conn.execute(
                            f"UPDATE {table} SET {status_col} = ? WHERE rowid = ?",
                            ("DISPATCHED", lead["rowid"]),
                        )
                    conn.commit()
                    results.append(
                        {
                            "rowid": lead["rowid"],
                            "email": lead["email"],
                            "status": "sent",
                            "http_status": status_code,
                        }
                    )
                else:
                    dry_count += 1
                    results.append(
                        {
                            "rowid": lead["rowid"],
                            "email": lead["email"],
                            "status": "dry_run",
                            "subject": res["payload"]["subject"],
                        }
                    )
            except (EmailDraftError, BrevoDispatchError) as exc:
                error_count += 1
                results.append(
                    {
                        "rowid": lead["rowid"],
                        "email": lead["email"],
                        "status": "error",
                        "error": str(exc),
                    }
                )

        return {
            "db_path": str(Path(db_path).expanduser()),
            "column_mapping": mapping,
            "sequence": sequence,
            "stage": stage,
            "mode": "live" if live else "dry_run",
            "mark_sent_enabled": bool(live and mark_sent and status_col),
            "summary": {
                "fetched": len(leads),
                "skipped_already_dispatched": int(
                    mapping.get("skipped_already_dispatched") or 0
                ),
                "dry_run": dry_count,
                "sent": sent_count,
                "errors": error_count,
            },
            "results": results,
        }
    finally:
        conn.close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Batch-dispatch Nomadik Security Sentinel drafts from leads.db."
    )
    parser.add_argument(
        "--db",
        default=str(DEFAULT_DB_PATH),
        help="Path to SQLite leads database",
    )
    parser.add_argument(
        "--file",
        default=str(DEFAULT_DRAFTS_PATH),
        help="Path to smb_and_lockdown_emails.json",
    )
    parser.add_argument(
        "--sequence",
        choices=list(EXPECTED_SEQUENCES),
        default="smb_sentinel",
        help="Email sequence to render",
    )
    parser.add_argument(
        "--stage",
        choices=list(EXPECTED_STAGES),
        default="initial",
        help="Sequence stage to render",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=5,
        help="Max un-dispatched leads to process in one batch",
    )
    parser.add_argument(
        "--status",
        default="",
        help="Optional exact status value filter if status column exists",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Send live emails via Brevo API (default is dry-run)",
    )
    parser.add_argument(
        "--mark-sent",
        action="store_true",
        help="With --live, update status column to DISPATCHED for sent leads",
    )
    return parser


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    try:
        report = run_batch(
            db_path=args.db,
            drafts_path=args.file,
            sequence=args.sequence,
            stage=args.stage,
            limit=args.limit,
            status_filter=args.status.strip() or None,
            live=args.live,
            mark_sent=args.mark_sent,
        )
    except (BatchDispatchError, EmailDraftError) as exc:
        print(f"ERROR: {exc}")
        return 1

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
