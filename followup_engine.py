import json
import os
import re
import sqlite3
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import quote

from sentinel_core.brevo import (
    check_daily_quota as _core_check_daily_quota,
    render_clean_html,
    send_brevo_email as _core_send_brevo_email,
)
from sentinel_core.config import BASE_DIR, load_env
from sentinel_core.db import connect_db as _connect_db

load_env(BASE_DIR / ".env.local", override=True)
load_env(BASE_DIR / ".env", override=False)

DB_PATH = Path(os.getenv("DB_PATH", BASE_DIR / "leads.db"))
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
if not OLLAMA_HOST.startswith(("http://", "https://")):
    OLLAMA_HOST = f"http://{OLLAMA_HOST}"
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:1b")
SENDER_NAME = os.getenv("SENDER_NAME", "Kalen Vandenbos")
SENDER_EMAIL = os.getenv("SENDER_EMAIL", "outreach@nomadik.site")
SENDER_ORG = os.getenv("SENDER_ORG", "Nomadik Security Operations")
PRICING_URL = os.getenv("PRICING_URL", "https://nomadik.site/audit")
LIVE_CAMPAIGN_CUTOFF = os.getenv("LIVE_CAMPAIGN_CUTOFF", "2026-11-27 22:00:00")
MAX_FOLLOWUPS_PER_RUN = int(os.getenv("MAX_FOLLOWUPS_PER_RUN", "40"))
FOLLOWUP_DELAY_DAYS = int(os.getenv("FOLLOWUP_DELAY_DAYS", "2"))

GENERIC_FIRST_NAMES = {
    "", "team", "admin", "info", "sales", "support", "contact", "office",
    "owner", "manager", "hello", "receptionist", "billing", "security",
    "frontdesk", "service", "services", "help", "careers", "hr",
}


def _clean_company_label(company_name: str, domain: str) -> str:
    raw = (company_name or "").strip()
    if not raw:
        return domain
    raw = re.split(r"\s*[|\u2014\u2013]\s*", raw, maxsplit=1)[0].strip()
    if not raw or len(raw) > 42 or raw.lower().startswith("hire the best"):
        return domain
    if raw.isupper() and len(raw) > 6:
        raw = raw.title()
    return raw


def _clean_greeting(prospect_name: str, company_label: str) -> str:
    raw = (prospect_name or "").strip()
    if raw and not raw.lower().endswith(" team"):
        first = re.sub(r"[^A-Za-z'-]", "", raw.split()[0])
        if first and len(first) >= 2 and first.lower() not in GENERIC_FIRST_NAMES:
            return f"Hi {first.capitalize()},"
    if company_label and "." not in company_label:
        return f"Hi {company_label} team,"
    return "Hi there,"


def _tier_slug(recommended_tier: Optional[str]) -> str:
    tier_up = (recommended_tier or "").strip().upper()
    if tier_up in ("EMERGENCY_1499", "EMERGENCY"):
        return "emergency_1499"
    return "core"


def build_audit_url(
    domain: str,
    recommended_tier: Optional[str] = None,
    base_url: Optional[str] = None,
) -> str:
    raw_base = (base_url or PRICING_URL or "https://nomadik.site/audit").strip()
    if "/teardown" in raw_base:
        raw_base = raw_base.replace("/teardown", "/audit")
    clean_base = raw_base.rstrip("/")
    clean_domain = (
        re.sub(r"^https?://", "", (domain or "").strip().lower())
        .split("/")[0]
        .strip(".")
    )
    if not clean_domain:
        return clean_base
    slug = _tier_slug(recommended_tier)
    return f"{clean_base}/?target={quote(clean_domain)}&tier={slug}"


def _get_brevo_api_key() -> str:
    load_env(BASE_DIR / ".env")
    return os.getenv("BREVO_API_KEY", "").strip()


def check_daily_quota(db_path=DB_PATH, daily_cap=280):
    return _core_check_daily_quota(db_path=db_path, daily_cap=daily_cap, cold_only=False)


def send_brevo_email(to_email: str, subject: str, text_body: str) -> bool:
    used, allowed = check_daily_quota(DB_PATH, int(os.getenv("BREVO_DAILY_CAP", "280")))
    if not allowed:
        print(f"[!] Total daily Brevo safety cap reached ({used}/280 in 24h); leaving 20 credits for manual replies.")
        return False
    api_key = _get_brevo_api_key()
    if not api_key:
        print("[!] BREVO_API_KEY missing; cannot send live follow-up.")
        return False
    try:
        _core_send_brevo_email(
            to_email=to_email,
            subject=subject,
            text_body=text_body,
            sender_name=SENDER_NAME,
            sender_email=SENDER_EMAIL,
            include_html=True,
            tags=["sentinel-perimeter"],
            api_key=api_key,
        )
        return True
    except Exception as exc:
        print(f"[!] Brevo send error for {to_email}: {exc}")
        return False


def upgrade_db_schema(db_path: Path = DB_PATH) -> None:
    conn = _connect_db(db_path)
    cursor = conn.cursor()
    cursor.execute("PRAGMA table_info(leads);")
    columns = [col[1] for col in cursor.fetchall()]

    if "recipient_email" not in columns:
        cursor.execute("ALTER TABLE leads ADD COLUMN recipient_email TEXT;")
    if "sequence_step" not in columns:
        cursor.execute("ALTER TABLE leads ADD COLUMN sequence_step INTEGER DEFAULT 0;")
    if "last_contacted_at" not in columns:
        cursor.execute("ALTER TABLE leads ADD COLUMN last_contacted_at TIMESTAMP;")
        cursor.execute(
            "UPDATE leads SET last_contacted_at = COALESCE(dispatched_at, created_at) WHERE last_contacted_at IS NULL;"
        )

    conn.commit()
    conn.close()


class FollowUpGenerator:
    @classmethod
    def generate_followup(
        cls,
        prospect_name: str,
        company_name: str,
        domain: str,
        step: int,
        original_subject: str,
        recommended_tier: Optional[str] = None,
    ) -> Dict[str, str]:
        company_label = _clean_company_label(company_name, domain)
        greeting = _clean_greeting(prospect_name, company_label)
        audit_url = build_audit_url(domain, recommended_tier)
        slug = _tier_slug(recommended_tier)
        tier_summary = (
            "4-Hour Emergency Lockdown ($1,499 one-time) or Sentinel Core ($99/mo, cancel anytime)"
            if slug == "emergency_1499"
            else "Sentinel Core ($99/mo, cancel anytime — includes exact fixes, zero downtime, and 24/7 watch)"
        )

        if step == 1:
            system_prompt = (
                f"You write plain-English business security follow-up emails for {SENDER_ORG}. "
                f"Keep it under 65 words, warm, clear, and jargon-free (explain risks in plain English). "
                f"Rules: 1. Start with '{greeting}'. "
                f"2. Briefly remind them of the live security check for {company_label} ({domain}) and include this exact link: {audit_url}. "
                f"3. Mention {tier_summary} and invite a quick reply if they want plain-English help. "
                f"4. Sign off cleanly as:\n{SENDER_NAME}\n{SENDER_ORG}"
            )
            user_prompt = (
                f"Company: {company_label}, Domain: {domain}, Audit URL: {audit_url}. "
                f"Subject must be: Re: {original_subject}"
            )
        else:
            system_prompt = (
                f"You write brief, respectful final follow-up emails for {SENDER_ORG}. "
                f"Keep it under 55 words and in plain business English. "
                f"Rules: 1. Start with '{greeting}'. "
                f"2. Note that if website security and email anti-spoofing on {domain} are already handled, you won't keep pinging them. "
                f"3. Include this exact link in case they want to check their live report later: {audit_url}. "
                f"4. Sign off cleanly as:\n{SENDER_NAME}\n{SENDER_ORG}"
            )
            user_prompt = (
                f"Company: {company_label}, Domain: {domain}, Audit URL: {audit_url}. "
                f"Subject must be: Re: {original_subject}"
            )

        payload = {
            "model": OLLAMA_MODEL,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "format": {
                "type": "object",
                "properties": {
                    "subject_line": {"type": "string"},
                    "email_body": {"type": "string"},
                },
                "required": ["subject_line", "email_body"],
            },
            "stream": False,
            "options": {"num_predict": 220, "temperature": 0.4},
        }

        try:
            req = urllib.request.Request(
                f"{OLLAMA_HOST}/api/chat",
                data=json.dumps(payload).encode("utf-8"),
                headers={"content-type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                raw = json.loads(resp.read().decode("utf-8")).get("message", {}).get("content", "").strip()
            match = re.search(r"\{.*\}", raw, re.DOTALL)
            clean_json = match.group(0) if match else raw
            data = json.loads(clean_json)
            body = str(data.get("email_body", "")).replace("<br><br>", "\n\n").replace("<br>", "\n").strip()
            if not body or "[" in body or audit_url not in body:
                raise ValueError("invalid/placeholder or missing personalized audit URL")
            data["subject_line"] = f"Re: {original_subject}"
            data["email_body"] = body
            return data
        except Exception:
            if step == 1:
                return {
                    "subject_line": f"Re: {original_subject}",
                    "email_body": (
                        f"{greeting}\n\n"
                        f"Quick note in case the security check for {company_label} ({domain}) got buried.\n\n"
                        f"You can view your live report and see how {tier_summary} works here:\n"
                        f"{audit_url}\n\n"
                        f"No software to install and zero downtime—or just reply if you want me to walk through what matters most in plain English.\n\n"
                        f"Best,\n{SENDER_NAME}\n{SENDER_ORG}"
                    ),
                }
            return {
                "subject_line": f"Re: {original_subject}",
                "email_body": (
                    f"{greeting}\n\n"
                    f"If website protection and email anti-spoofing on {domain} are already covered, I will leave it there and won't follow up again.\n\n"
                    f"Whenever you want to check your live report or turn on monitoring, your link stays ready here:\n"
                    f"{audit_url}\n\n"
                    f"Best,\n{SENDER_NAME}\n{SENDER_ORG}"
                ),
            }


def _parse_utc(ts_val: Any) -> datetime:
    cleaned = str(ts_val).replace("T", " ").split(".")[0].strip()
    return datetime.strptime(cleaned, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


def process_followups(dry_run: bool = False, limit: int = MAX_FOLLOWUPS_PER_RUN) -> int:
    upgrade_db_schema()
    conn = _connect_db(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT * FROM leads
        WHERE status IN ('DISPATCHED', 'DISPATCHED_ACTIVE', 'FOLLOWUP_SENT')
          AND sequence_step < 2
          AND company_name IS NOT NULL
          AND TRIM(company_name) != ''
          AND COALESCE(dispatched_at, updated_at, created_at) >= ?
        ORDER BY COALESCE(last_contacted_at, dispatched_at, created_at) ASC
        """,
        (LIVE_CAMPAIGN_CUTOFF,),
    )
    leads = cursor.fetchall()
    print(f"[*] Found {len(leads)} eligible live-campaign lead(s) in the follow-up queue.")

    now_utc = datetime.now(timezone.utc)
    processed = 0

    for lead in leads:
        if processed >= limit:
            print(f"[*] Reached MAX_FOLLOWUPS_PER_RUN ({limit}); stopping batch.")
            break

        lead_id = lead["id"]
        company = str(lead["company_name"]).strip()
        domain = str(lead["domain"]).strip()
        keys = set(lead.keys())
        raw_name = lead["prospect_name"] if "prospect_name" in keys and lead["prospect_name"] else ""
        name = str(raw_name).strip()
        rec_tier = lead["recommended_tier"] if "recommended_tier" in keys and lead["recommended_tier"] else "CORE"
        step = int(lead["sequence_step"] or 0)
        last_contact = (
            (lead["last_contacted_at"] if "last_contacted_at" in keys and lead["last_contacted_at"] else None)
            or (lead["dispatched_at"] if "dispatched_at" in keys and lead["dispatched_at"] else None)
            or (lead["updated_at"] if "updated_at" in keys and lead["updated_at"] else None)
            or lead["created_at"]
        )
        target_email = (
            (lead["contact_email"] if "contact_email" in keys and lead["contact_email"] else None)
            or (lead["email"] if "email" in keys and lead["email"] else None)
            or (lead["recipient_email"] if "recipient_email" in keys and lead["recipient_email"] else None)
        )
        if not target_email:
            continue
        subject_orig = (
            str(lead["subject_line"]).strip()
            if "subject_line" in keys and lead["subject_line"]
            else f"Security Notice: Perimeter Exposure Report for {company}"
        )

        try:
            last_dt = _parse_utc(last_contact)
        except Exception:
            last_dt = now_utc

        elapsed_hours = (now_utc - last_dt).total_seconds() / 3600.0
        required_hours = FOLLOWUP_DELAY_DAYS * 24.0

        if elapsed_hours < required_hours and not dry_run:
            continue

        next_step = step + 1
        pitch = FollowUpGenerator.generate_followup(
            name, company, domain, next_step, subject_orig, recommended_tier=rec_tier
        )
        sub = pitch.get("subject_line", f"Re: {subject_orig}")
        body = pitch.get("email_body", "")

        if dry_run:
            print(f"\n[DRY RUN] Step {next_step} -> {target_email} ({elapsed_hours:.1f}h elapsed)")
            print(f"Subject: {sub}\n{body}\n" + "-" * 50)
            processed += 1
            if processed >= 3:
                print(f"[DRY RUN] Previewed 3 of {len(leads)} eligible leads.")
                break
            continue

        sent = send_brevo_email(str(target_email).strip(), sub, body)
        if not sent:
            print(f"[!] Skipped DB update for {target_email} due to dispatch failure.")
            continue

        status_update = "COMPLETED" if next_step >= 2 else "FOLLOWUP_SENT"
        now_str = now_utc.strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute(
            """
            UPDATE leads
            SET sequence_step = ?, last_contacted_at = ?, updated_at = ?, status = ?
            WHERE id = ?
            """,
            (next_step, now_str, now_str, status_update, lead_id),
        )
        conn.commit()
        processed += 1
        print(f"[+] Sent Step {next_step} to {target_email} -> {status_update}")

    conn.close()
    print(f"[*] Follow-up run complete. Processed: {processed}")
    return processed


if __name__ == "__main__":
    import sys

    is_dry = "--dry-run" in sys.argv
    process_followups(dry_run=is_dry)
