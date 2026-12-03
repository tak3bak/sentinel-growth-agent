import json
import os
import sqlite3
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from sentinel_core.brevo import check_daily_quota, send_brevo_email
from sentinel_core.config import BASE_DIR, load_env
from sentinel_core.db import connect_db

load_env(BASE_DIR / ".env.local", override=True)
load_env(BASE_DIR / ".env", override=False)

DB_PATH = Path(os.getenv("DB_PATH", BASE_DIR / "leads.db"))
SENDER_NAME = os.getenv("SENDER_NAME", "Kalen Vandenbos")
SENDER_EMAIL = os.getenv("SENDER_EMAIL", "outreach@nomadik.site")
SENDER_ORG = os.getenv("SENDER_ORG", "Nomadik Security Operations")

TARGETS = [
    {
        "domain": "springersteinberg.com",
        "company": "Springer & Steinberg, P.C.",
        "email": "law@springersteinberg.com",
        "tier": "emergency_1499",
        "clicks": 9,
        "hook": "For a law practice, client confidentiality and email trust matter most—so I flagged your report under our 4-Hour Emergency Lockdown ($1,499 one-time) option alongside Sentinel Core ($99/mo, cancel anytime).",
    },
    {
        "domain": "longmontdentist.com",
        "company": "Dentist Longmont, CO",
        "email": "coats@longmontdentist.com",
        "tier": "core",
        "clicks": 8,
        "hook": "In plain English, we look at whether outsiders can spoof your practice's email address and whether your website has basic browser protections in place.",
    },
    {
        "domain": "williamsweese.com",
        "company": "Williams Weese Pepple & Ferguson",
        "email": "info@williamsweese.com",
        "tier": "core",
        "clicks": 7,
        "hook": "We keep this simple: verify email anti-spoofing (so attackers cannot send fake messages looking like your firm), check core website security headers, and provide clear copy-paste fixes without touching your live site.",
    },
    {
        "domain": "haldemaninc.com",
        "company": "Haldeman Inc.",
        "email": "info@haldemaninc.com",
        "tier": "core",
        "clicks": 10,
        "hook": "If your team has already reviewed the findings and wants ongoing monitoring plus exact fixes without site downtime, Sentinel Core ($99/mo, cancel anytime) covers it cleanly.",
    },
    {
        "domain": "evergreenflooring.com",
        "company": "Evergreen Flooring",
        "email": "ivan@evergreenflooring.com",
        "tier": "core",
        "clicks": 6,
        "hook": "In plain English, we look at whether outsiders can spoof your company's email address to trick customers or vendors, and whether your website has basic browser protections in place.",
    },
    {
        "domain": "parkerconcrete.com",
        "company": "Parker Concrete",
        "email": "receptionist@parkerconcrete.com",
        "tier": "core",
        "clicks": 6,
        "hook": "In plain English, we look at whether outsiders can spoof your company's email address to trick customers or vendors, and whether your website has basic browser protections in place.",
    },
]


def _doh_txt(name: str) -> List[str]:
    url = f"https://cloudflare-dns.com/dns-query?name={name}&type=TXT"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return [
            ans.get("data", "").strip('"')
            for ans in data.get("Answer", [])
            if ans.get("type") == 16
        ]
    except Exception:
        return []


def check_live_findings(domain: str) -> str:
    notes = []
    dmarc_recs = _doh_txt(f"_dmarc.{domain}")
    if not any("v=dmarc1" in r.lower() for r in dmarc_recs):
        notes.append("No DMARC email anti-spoofing record is published yet (outsiders could spoof your domain in phishing emails).")
    elif any("p=none" in r.lower() for r in dmarc_recs):
        notes.append("Your DMARC email record is in monitor-only mode (p=none), so spoofed emails aren't blocked yet.")

    spf_recs = _doh_txt(domain)
    if not any("v=spf1" in r.lower() for r in spf_recs):
        notes.append("Missing an SPF sender authorization record.")

    try:
        req = urllib.request.Request(
            f"https://{domain}",
            headers={"User-Agent": "NomadikSecurityPostureCheck/1.0"},
            method="HEAD",
        )
        with urllib.request.urlopen(req, timeout=6) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            if "strict-transport-security" not in headers:
                notes.append("Missing HSTS browser encryption enforcement header.")
            if "content-security-policy" not in headers:
                notes.append("Missing Content-Security-Policy (CSP) script protection header.")
    except Exception:
        pass

    if not notes:
        return "Live baseline verified—ready for continuous drift monitoring and automated header/DNS hardening."
    return "Specifically on your live domain right now: " + " ".join(notes[:2])


def build_email(target: Dict[str, Any]) -> tuple[str, str]:
    domain = target["domain"]
    company = target["company"]
    tier = target["tier"]
    audit_url = f"https://nomadik.site/audit/?target={domain}&tier={tier}"
    live_finding = check_live_findings(domain)

    subject = f"Re: Security Notice: Perimeter Exposure Report for {company}"
    body = (
        f"Hi there,\n\n"
        f"I noticed {target['clicks']} repeat views on the external security check for {domain}. "
        f"{target['hook']}\n\n"
        f"{live_finding}\n\n"
        f"You can review your live report and activate protection here:\n"
        f"{audit_url}\n\n"
        f"Zero software to install and zero downtime—or just reply if you want a 2-minute plain-English summary of what to fix first.\n\n"
        f"Best,\n"
        f"{SENDER_NAME}\n"
        f"{SENDER_ORG}"
    )
    return subject, body


def main(dry_run: bool = False) -> None:
    api_key = os.getenv("BREVO_API_KEY", "").strip()
    if not api_key and not dry_run:
        print("[!] BREVO_API_KEY missing; aborting dispatch.")
        sys.exit(1)

    used, allowed = check_daily_quota(DB_PATH, daily_cap=280, cold_only=False)
    if not allowed and not dry_run:
        print(f"[!] Daily Brevo quota cap reached ({used}/280); aborting.")
        sys.exit(1)

    conn = connect_db(DB_PATH)
    cursor = conn.cursor()
    now_iso = datetime.now(timezone.utc).isoformat()
    sent_count = 0

    for target in TARGETS:
        domain = target["domain"]
        email = target["email"]

        # Skip if already replied, bounced, or converted
        row = cursor.execute(
            "SELECT id, status, outreach_notes FROM leads WHERE LOWER(domain) = LOWER(?)",
            (domain,),
        ).fetchone()
        if row:
            st = (row[1] or "").upper()
            if st in ("REPLIED", "BOUNCED", "CONVERTED", "CUSTOMER", "DISQUALIFIED"):
                print(f"[-] Skipping {domain} (status={st})")
                continue

        subject, body = build_email(target)

        if dry_run:
            print(f"\n[DRY RUN] -> {email} ({domain})")
            print(f"Subject: {subject}\n{body}\n" + "-" * 55)
            continue

        try:
            send_brevo_email(
                to_email=email,
                subject=subject,
                text_body=body,
                sender_name=SENDER_NAME,
                sender_email=SENDER_EMAIL,
                include_html=True,
                tags=["sentinel-warm-priority"],
                api_key=api_key,
            )
            sent_count += 1
            print(f"[+] Dispatched morning priority follow-up to {email} ({domain})")

            if row:
                old_notes = (row[2] or "").strip()
                new_note = f"morning priority 1:1 sent {now_iso} ({target['clicks']}x clicks)"
                combined = f"{old_notes} | {new_note}" if old_notes else new_note
                cursor.execute(
                    "UPDATE leads SET outreach_notes = ?, last_contacted_at = ?, updated_at = ? WHERE id = ?",
                    (combined, now_iso, now_iso, row[0]),
                )
                conn.commit()
        except Exception as exc:
            print(f"[!] Failed to send to {email}: {exc}")

    conn.close()
    print(f"[*] Morning warm priority run complete. Sent: {sent_count}/{len(TARGETS)}")


if __name__ == "__main__":
    main(dry_run="--dry-run" in sys.argv)
