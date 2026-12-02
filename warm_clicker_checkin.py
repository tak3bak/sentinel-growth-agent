#!/usr/bin/env python3
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from sentinel_core.brevo import fetch_brevo_events, send_brevo_email
from sentinel_core.config import BASE_DIR, DB_PATH, load_env
from sentinel_core.db import connect_db

SENDER_EMAIL = os.getenv("WARM_SENDER_EMAIL", "kalen@nomadik.site")
SENDER_NAME = os.getenv("SENDER_NAME", "Kalen Vandenbos")
SENDER_ORG = os.getenv("SENDER_ORG", "Nomadik Security Operations")
MAX_WARM_PER_RUN = int(os.getenv("MAX_WARM_PER_RUN", "5"))


def fetch_human_clickers(api_key: str) -> Counter:
    events = fetch_brevo_events(event="clicks", limit=250, api_key=api_key)
    counts = Counter()
    for ev in events:
        em = (ev.get("email") or "").strip().lower()
        if em and "nomadik.site" not in em:
            counts[em] += 1
    return Counter({em: c for em, c in counts.items() if 1 <= c <= 10})


def send_plain_checkin(api_key: str, to_email: str, domain: str, company: str, ai_hook: str) -> str:
    hook_clean = (ai_hook or "").strip()
    if hook_clean:
        subject = f"Quick note on {domain} ({hook_clean[:48]})"
        detail = f"regarding {hook_clean}"
    else:
        subject = f"Quick question on {domain}'s perimeter report"
        detail = "regarding the passive perimeter & DMARC/SPF findings"

    body = (
        f"Hi {company or domain} Team,\n\n"
        f"Saw you checked out our passive security report for {domain} {detail}. "
        f"If you'd like the raw technical breakdown or exact edge remediation config, "
        f"just reply here and I'll send it right over.\n\n"
        f"Best,\n{SENDER_NAME}\n{SENDER_ORG}"
    )
    return send_brevo_email(
        to_email=to_email,
        subject=subject,
        text_body=body,
        sender_name=SENDER_NAME,
        sender_email=SENDER_EMAIL,
        reply_to_email=SENDER_EMAIL,
        include_html=False,
        api_key=api_key,
    )


def run_warm_checkins(dry_run: bool = False) -> int:
    load_env(BASE_DIR / ".env")
    api_key = os.getenv("BREVO_API_KEY", "").strip()
    if not api_key:
        print("[!] BREVO_API_KEY missing; skipping warm clicker check-ins.")
        return 0

    clickers = fetch_human_clickers(api_key)
    if not clickers:
        print("[*] No new 1-10x human clickers found.")
        return 0

    conn = connect_db(DB_PATH, row_factory=True)
    sent_count = 0
    now_iso = datetime.now(timezone.utc).isoformat()

    for email, clicks in clickers.most_common():
        if sent_count >= MAX_WARM_PER_RUN:
            break
        row = conn.execute(
            """
            SELECT id, domain, company_name, status, ai_hook, outreach_notes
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
        if status in ("REPLIED", "CONVERTED", "DISQUALIFIED", "BOUNCED"):
            continue
        if "plain-text checkin sent" in notes.lower():
            continue

        domain = (row["domain"] or "").strip()
        company = (row["company_name"] or domain).strip()
        ai_hook = (row["ai_hook"] or "").strip()

        if dry_run:
            print(f"[DRY RUN] Would send warm check-in to {email} ({domain}, {clicks}x clicks)")
            sent_count += 1
            continue

        try:
            msg_id = send_plain_checkin(api_key, email, domain, company, ai_hook)
            conn.execute(
                "UPDATE leads SET outreach_notes = COALESCE(outreach_notes || ' | ', '') || ?, updated_at = ? WHERE id = ?",
                (f"1:1 plain-text checkin sent {now_iso} ({clicks}x clicks)", now_iso, row["id"]),
            )
            conn.commit()
            sent_count += 1
            print(f"[+] Warm check-in sent -> {email} ({domain}, {clicks}x clicks) | msgId: {msg_id}")
        except Exception as exc:
            print(f"[!] Warm check-in failed for {email}: {exc}")

    conn.close()
    return sent_count


if __name__ == "__main__":
    import sys
    run_warm_checkins(dry_run="--dry-run" in sys.argv)
