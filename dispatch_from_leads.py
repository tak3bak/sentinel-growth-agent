#!/usr/bin/env python3
"""Batch-dispatch Nomadik Security Sentinel email drafts from SQLite leads.db."""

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

from brevo_draft_dispatcher import BrevoDispatchError, send_draft_via_brevo  # noqa: E402
from load_email_drafts import (  # noqa: E402
    DEFAULT_DRAFTS_PATH,
    EmailDraftError,
    EXPECTED_SEQUENCES,
    EXPECTED_STAGES,
    load_email_drafts,
)

DEFAULT_DB_PATH = ENGINE_DIR / "leads.db"
GENERIC_COMPANY_NAMES = {"my site", "home", "contact", "contact us", "welcome", "index"}


class BatchDispatchError(Exception):
    """Raised when leads.db is missing or lacks required schema columns."""


def _detect_leads_table(conn: sqlite3.Connection) -> str:
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='leads'"
    ).fetchone()
    if row:
        return "leads"

    tables = [
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    ]
    if not tables:
        raise BatchDispatchError("No tables found in SQLite database.")
    return str(tables[0])


def _get_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return {str(r[1]) for r in rows}


def _pick_first_column(columns: set[str], candidates: tuple[str, ...]) -> str | None:
    lower_map = {c.lower(): c for c in columns}
    for cand in candidates:
        if cand.lower() in lower_map:
            return lower_map[cand.lower()]
    return None


def _ensure_outreach_log_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sentinel_draft_dispatches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            lead_rowid INTEGER NOT NULL,
            email TEXT NOT NULL,
            sequence_name TEXT NOT NULL,
            stage_name TEXT NOT NULL,
            mode TEXT NOT NULL,
            status_code INTEGER,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_sentinel_dispatches_seq_stage
        ON sentinel_draft_dispatches (sequence_name, stage_name, email)
        """
    )
    conn.commit()


def _count_stage_sent_today(conn: sqlite3.Connection, stage: str) -> int:
    row = conn.execute(
        """
        SELECT COUNT(*)
        FROM sentinel_draft_dispatches
        WHERE stage_name = ?
          AND mode = 'live'
          AND date(created_at) = date('now')
        """,
        (stage,),
    ).fetchone()
    return int(row[0]) if row else 0


def _fetch_already_dispatched(
    conn: sqlite3.Connection,
    sequence: str,
    stage: str,
) -> tuple[set[int], set[str]]:
    rows = conn.execute(
        """
        SELECT lead_rowid, email
        FROM sentinel_draft_dispatches
        WHERE sequence_name = ? AND stage_name = ? AND mode = 'live'
        """,
        (sequence, stage),
    ).fetchall()
    seen_rowids: set[int] = set()
    seen_emails: set[str] = set()
    for r in rows:
        if r[0] is not None:
            seen_rowids.add(int(r[0]))
        email_val = r[1]
        if isinstance(email_val, str) and email_val.strip():
            seen_emails.add(email_val.strip().lower())
    return seen_rowids, seen_emails


def _clean_company(raw_company: str) -> str:
    cleaned = raw_company.strip()
    if cleaned.lower().startswith("contact "):
        cleaned = cleaned[8:].strip()
    if cleaned.lower() in GENERIC_COMPANY_NAMES:
        return ""
    return cleaned


def fetch_candidate_leads(
    db_path: Path | str,
    sequence: str,
    stage: str,
    limit: int = 10,
    status_filter: str | None = None,
    min_age_days: int = 0,
    max_age_days: int = 0,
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
        domain_col = _pick_first_column(cols, ("domain", "website", "host"))
        status_col = _pick_first_column(
            cols, ("status", "outreach_status", "state")
        )
        age_col = _pick_first_column(
            cols, ("dispatched_at", "last_contacted_at", "updated_at")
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
            f"{domain_col} AS _domain" if domain_col else "'' AS _domain",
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

        if stage == "initial" and "dispatched_at" in cols:
            sql += " AND (dispatched_at IS NULL OR TRIM(dispatched_at) = '')"

        if min_age_days > 0 and age_col:
            sql += f" AND {age_col} IS NOT NULL AND datetime({age_col}) <= datetime('now', ?)"
            params.append(f"-{int(min_age_days)} days")

        if max_age_days > 0 and age_col:
            sql += f" AND {age_col} IS NOT NULL AND datetime({age_col}) >= datetime('now', ?)"
            params.append(f"-{int(max_age_days)} days")

        sql += (
            " ORDER BY COALESCE(lead_score, 0) DESC, rowid ASC"
            if "lead_score" in cols
            else " ORDER BY rowid ASC"
        )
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
            raw_domain = str(r["_domain"] or "").strip().lower()
            if not raw_domain and "@" in norm_email:
                raw_domain = norm_email.split("@", 1)[1].strip()

            leads.append(
                {
                    "rowid": rowid,
                    "email": email,
                    "first_name": first_name,
                    "company": _clean_company(str(r["_company"] or "")),
                    "domain": raw_domain,
                    "status": str(r["_status"] or "").strip(),
                }
            )

        mapping: dict[str, Any] = {
            "table": table,
            "email_col": email_col,
            "name_col": name_col,
            "company_col": company_col,
            "domain_col": domain_col,
            "status_col": status_col,
            "age_col": age_col,
            "min_age_days": min_age_days,
            "max_age_days": max_age_days,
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
    min_age_days: int,
    max_age_days: int,
    max_per_day: int,
    live: bool,
    mark_sent: bool,
) -> dict[str, Any]:
    """Run batch dry-run or live dispatch over un-dispatched candidate leads."""
    drafts_data = load_email_drafts(drafts_path)
    path = Path(db_path).expanduser()

    conn_check = sqlite3.connect(str(path))
    try:
        _ensure_outreach_log_table(conn_check)
        sent_today = _count_stage_sent_today(conn_check, stage)
    finally:
        conn_check.close()

    effective_limit = max(0, int(limit))
    if max_per_day > 0:
        remaining_today = max(0, int(max_per_day) - sent_today)
        if live and remaining_today == 0:
            return {
                "db_path": str(path),
                "sequence": sequence,
                "stage": stage,
                "mode": "live",
                "summary": {
                    "fetched": 0,
                    "sent_today": sent_today,
                    "max_per_day": max_per_day,
                    "sent": 0,
                    "errors": 0,
                    "note": f"Daily cap reached for stage '{stage}' ({sent_today}/{max_per_day}).",
                },
                "results": [],
            }
        if live:
            effective_limit = min(effective_limit, remaining_today)

    leads, mapping = fetch_candidate_leads(
        db_path=path,
        sequence=sequence,
        stage=stage,
        limit=max(1, effective_limit),
        status_filter=status_filter,
        min_age_days=min_age_days,
        max_age_days=max_age_days,
    )
    if effective_limit == 0:
        leads = []

    conn = sqlite3.connect(str(path))
    try:
        conn.execute("PRAGMA busy_timeout=30000;")
        _ensure_outreach_log_table(conn)
        cols = _get_columns(conn, str(mapping["table"]))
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
                    domain=lead["domain"] or None,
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
                        new_status = "FOLLOWUP_SENT" if stage != "initial" else "DISPATCHED"
                        set_clauses = [f"{status_col} = ?"]
                        update_params: list[Any] = [new_status]
                        if "last_contacted_at" in cols:
                            set_clauses.append("last_contacted_at = ?")
                            update_params.append(now_iso)
                        if stage == "initial" and "dispatched_at" in cols:
                            set_clauses.append("dispatched_at = ?")
                            update_params.append(now_iso)
                        if "updated_at" in cols:
                            set_clauses.append("updated_at = ?")
                            update_params.append(now_iso)
                        update_params.append(lead["rowid"])
                        conn.execute(
                            f"UPDATE {table} SET {', '.join(set_clauses)} WHERE rowid = ?",
                            update_params,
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
                            "body": res["payload"]["textContent"],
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
            "db_path": str(path),
            "column_mapping": mapping,
            "sequence": sequence,
            "stage": stage,
            "mode": "live" if live else "dry_run",
            "mark_sent_enabled": bool(live and mark_sent and status_col),
            "summary": {
                "fetched": len(leads),
                "sent_today_prior": sent_today,
                "max_per_day": max_per_day,
                "skipped_already_dispatched": mapping["skipped_already_dispatched"],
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
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to SQLite leads database")
    parser.add_argument("--file", default=str(DEFAULT_DRAFTS_PATH), help="Path to smb_and_lockdown_emails.json")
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
    parser.add_argument("--limit", type=int, default=10, help="Max un-dispatched leads to process in one batch")
    parser.add_argument("--status", default=None, help="Optional exact status value filter if status column exists")
    parser.add_argument(
        "--min-age-days",
        type=int,
        default=0,
        help="Only include leads whose dispatched_at/last_contacted_at is at least N days old",
    )
    parser.add_argument(
        "--max-age-days",
        type=int,
        default=0,
        help="Only include leads whose dispatched_at/last_contacted_at is at most N days old",
    )
    parser.add_argument(
        "--max-per-day",
        type=int,
        default=10,
        help="Enforce a hard daily cap per stage in sentinel_draft_dispatches (0 disables)",
    )
    parser.add_argument("--live", action="store_true", help="Send live emails via Brevo API (default is dry-run)")
    parser.add_argument(
        "--mark-sent",
        action="store_true",
        help="With --live, update status column to DISPATCHED (or FOLLOWUP_SENT for follow-ups)",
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
            status_filter=args.status,
            min_age_days=args.min_age_days,
            max_age_days=args.max_age_days,
            max_per_day=args.max_per_day,
            live=args.live,
            mark_sent=args.mark_sent,
        )
    except (BatchDispatchError, EmailDraftError, BrevoDispatchError) as exc:
        print(f"ERROR: {exc}")
        return 1

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
