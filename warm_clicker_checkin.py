#!/usr/bin/env python3
import json
import os
import sqlite3
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("DB_PATH", BASE_DIR / "leads.db"))
SENDER_EMAIL = os.getenv("WARM_SENDER_EMAIL", "kalen@nomadik.site")
SENDER_NAME = os.getenv("SENDER_NAME", "Kalen Vandenbos")
SENDER_ORG = os.getenv("SENDER_ORG", "Nomadik Security Operations")
MAX_WARM_PER_RUN = int(os.getenv("MAX_WARM_PER_RUN", "5"))


def _load_env() -> None:
    env_path = BASE_DIR / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def fetch_human_clickers(api_key: str) -> Counter:
    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/statistics/events?limit=250&event=clicks",
        headers={"api-key": api_key, "accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        events = json.loads(resp.read().decode("utf-8")).get("events", [])
    counts = Counter()
    for ev in events:
        em = (ev.get("email") or "").strip().lower()
        if em and "nomadik.site" not in em:
            counts[em] += 1
    # Filter to 1..10 clicks to exclude automated link-detonation gateways (>10 clicks)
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
    payload = json.dumps({
        "sender": {"name": SENDER_NAME, "email": SENDER_EMAIL},
        "replyTo": {"name": SENDER_NAME, "email": SENDER_EMAIL},
        "to": [{"email": to_email}],
        "subject": subject,
        "textContent": body,
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=payload,
        headers={"api-key": api_key, "Content-Type": "application/json", "accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8")).get("messageId", "")


def run_warm_checkins(dry_run: bool = False) -> int:
    _load_env()
    api_key = os.getenv("BREVO_API_KEY", "").strip()
    if not api_key:
        print("[!] BREVO_API_KEY missing; skipping warm clicker check-ins.")
        return 0

    clickers = fetch_human_clickers(api_key)
    if not clickers:
        print("[*] No new 1-10x human clickers found.")
        return 0

    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=30000;")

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
