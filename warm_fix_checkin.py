#!/usr/bin/env python3
import os
import sys
from collections import Counter
from datetime import datetime, timezone

from sentinel_core.brevo import fetch_brevo_events, send_brevo_email
from sentinel_core.config import BASE_DIR, DB_PATH, load_env
from sentinel_core.db import connect_db

SENDER_EMAIL = os.getenv("WARM_SENDER_EMAIL", "kalen@nomadik.site")
SENDER_NAME = os.getenv("SENDER_NAME", "Kalen Vandenbos")
SENDER_ORG = os.getenv("SENDER_ORG", "Nomadik Security Operations")

SKIP_STATUSES = {"REPLIED", "CONVERTED", "DISQUALIFIED", "BOUNCED"}
FIX_NOTE_MARKER = "fix-resolved checkin sent"


def fetch_clickers(api_key: str) -> Counter:
    events = fetch_brevo_events(event="clicks", limit=250, api_key=api_key)
    counts = Counter()
    for ev in events:
        em = (ev.get("email") or "").strip().lower()
        if em and "nomadik.site" not in em:
            counts[em] += 1
    return counts


def send_fix_checkin(
    api_key: str,
    to_email: str,
    domain: str,
    company: str,
) -> str:
    body = (
        f"Hi,\n\n"
        f"We noticed your clicks on the link for {company} ({domain}) and wanted to let you know "
        f"we have fixed the issue on our end. If you would like to come back and check us out, "
        f"we would love to have you.\n\n"
        f"You can revisit the check here: https://nomadik.site/audit/?target={domain}\n"
        f"Or just reply directly here if you want me to walk through anything.\n\n"
        f"Best,\n"
        f"{SENDER_NAME}\n"
        f"{SENDER_ORG}"
    )
    return send_brevo_email(
        to_email=to_email,
        subject=f"Issue fixed for {domain} - welcome back to check it out",
        text_body=body,
        sender_name=SENDER_NAME,
        sender_email=SENDER_EMAIL,
        reply_to_email=SENDER_EMAIL,
        include_html=False,
        api_key=api_key,
    )


def run_fix_checkins(dry_run: bool = False) -> int:
    load_env(BASE_DIR / ".env")
    api_key = os.getenv("BREVO_API_KEY", "").strip()
    if not api_key:
        print("[!] BREVO_API_KEY missing; skipping fix-resolved check-ins.")
        return 0

    clickers = fetch_clickers(api_key)
    if not clickers:
        print("[*] No clickers found.")
        return 0

    conn = connect_db(DB_PATH, row_factory=True)
    sent_count = 0
    now_iso = datetime.now(timezone.utc).isoformat()

    for email, clicks in clickers.most_common():
        row = conn.execute(
            """
            SELECT id, domain, company_name, status, outreach_notes
            FROM leads
            WHERE LOWER(COALESCE(contact_email, email, recipient_email, '')) = ?
            LIMIT 1
            """,
            (email,),
        ).fetchone()
        if not row:
            continue

        status = (row["status"] or "").upper()
        notes = row["outreach_notes"] or ""
        if status in SKIP_STATUSES:
            continue
        if FIX_NOTE_MARKER in notes.lower():
            continue

        domain = (row["domain"] or "").strip()
        company = (row["company_name"] or domain).strip()

        if dry_run:
            print(f"[DRY RUN] Would send fix-resolved check-in to {email} ({domain}, {clicks}x clicks, status={status})")
            sent_count += 1
            continue

        try:
            msg_id = send_fix_checkin(api_key, email, domain, company)
            conn.execute(
                "UPDATE leads SET outreach_notes = COALESCE(outreach_notes || ' | ', '') || ?, updated_at = ? WHERE id = ?",
                (f"{FIX_NOTE_MARKER} {now_iso} ({clicks}x clicks)", now_iso, row["id"]),
            )
            conn.commit()
            sent_count += 1
            print(f"[+] Fix-resolved check-in sent -> {email} ({domain}, {clicks}x clicks) | msgId: {msg_id}")
        except Exception as exc:
            print(f"[!] Fix-resolved check-in failed for {email}: {exc}")

    conn.close()
    return sent_count


if __name__ == "__main__":
    run_fix_checkins(dry_run="--dry-run" in sys.argv)
