#!/usr/bin/env python3
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import quote

from sentinel_core.brevo import fetch_brevo_events, send_brevo_email
from sentinel_core.config import BASE_DIR, DB_PATH, load_env
from sentinel_core.db import connect_db

GENERIC_FIRST_NAMES = {
    "", "team", "admin", "info", "sales", "support", "contact", "office",
    "owner", "manager", "hello", "receptionist", "billing", "security",
    "frontdesk", "service", "services", "help", "careers", "hr",
}


def _clean_company_name(company: str, domain: str) -> str:
    raw = (company or "").strip()
    if not raw:
        return domain
    raw = re.split(r"\s*[|\u2014\u2013]\s*", raw, maxsplit=1)[0].strip()
    if not raw or len(raw) > 42 or raw.lower().startswith("hire the best"):
        return domain
    if raw.isupper() and len(raw) > 6:
        raw = raw.title()
    return raw


def _clean_greeting(prospect_name: str, company: str) -> str:
    raw = (prospect_name or "").strip()
    if raw:
        first = re.sub(r"[^A-Za-z'-]", "", raw.split()[0])
        if first and len(first) >= 2 and first.lower() not in GENERIC_FIRST_NAMES:
            return f"Hi {first.capitalize()},"
    return f"Hi {company} team," if company and "." not in company else "Hi there,"


def _build_audit_url(audit_base_url: str, domain: str, recommended_tier: str) -> str:
    tier_slug = "emergency_1499" if (recommended_tier or "").upper() == "EMERGENCY_1499" else "core"
    base = audit_base_url.rstrip("/")
    return f"{base}/?target={quote(domain)}&tier={tier_slug}"


def _plain_gap_note(domain: str, dmarc_record: str, spf_record: str, ai_hook: str) -> str:
    dmarc_l = (dmarc_record or "").lower()
    spf_l = (spf_record or "").lower()
    if not dmarc_l or "v=dmarc1" not in dmarc_l or "p=none" in dmarc_l:
        return (
            f"Right now {domain} does not have an enforced DMARC anti-spoofing policy, "
            f"which leaves room for scammers to impersonate your domain in fake invoices or client phishing emails."
        )
    if not spf_l or "v=spf1" not in spf_l:
        return (
            f"Right now {domain} is missing an SPF sender policy, which weakens spoofing defense "
            f"and can hurt normal business email deliverability."
        )
    hook = (ai_hook or "").strip()
    if hook:
        return hook
    return f"Our passive check flagged fixable website header and email security gaps on {domain}."


def fetch_human_clickers(api_key: str) -> Counter:
    events = fetch_brevo_events(event="clicks", limit=250, api_key=api_key)
    counts = Counter()
    for ev in events:
        em = (ev.get("email") or "").strip().lower()
        if em and "nomadik.site" not in em:
            counts[em] += 1
    return counts


def send_plain_checkin(
    api_key: str,
    to_email: str,
    domain: str,
    company: str,
    ai_hook: str,
    *,
    prospect_name: str = "",
    recommended_tier: str = "CORE",
    dmarc_record: str = "",
    spf_record: str = "",
    sender_name: str = "Kalen Vandenbos",
    sender_email: str = "kalen@nomadik.site",
    sender_org: str = "Nomadik Security Operations",
    audit_base_url: str = "https://nomadik.site/audit",
) -> str:
    clean_co = _clean_company_name(company, domain)
    greeting = _clean_greeting(prospect_name, clean_co)
    gap_note = _plain_gap_note(domain, dmarc_record, spf_record, ai_hook)
    audit_url = _build_audit_url(audit_base_url, domain, recommended_tier)
    is_emergency = (recommended_tier or "").upper() == "EMERGENCY_1499"

    if is_emergency:
        offer_line = (
            "1. Review the live report and start 4-Hour Emergency Containment ($1,499 one-time) "
            "or Sentinel Core continuous monitoring ($99/mo, cancel anytime):\n"
            f"   {audit_url}"
        )
    else:
        offer_line = (
            "1. Review the live plain-English report and activate Sentinel Core ($99/mo, cancel anytime — "
            "includes exact DNS/header fixes, zero downtime, and 24/7 monitoring):\n"
            f"   {audit_url}"
        )

    body = (
        f"{greeting}\n\n"
        f"I noticed someone on your team checked out the security report for {domain}.\n\n"
        f"{gap_note}\n\n"
        f"To make next steps easy, you have two simple options:\n\n"
        f"{offer_line}\n\n"
        f"2. Reply \"WALKTHROUGH\" (or with any question) and I will send back a 2-minute plain-English "
        f"breakdown for {clean_co} — no sales call required.\n\n"
        f"Best,\n"
        f"{sender_name}\n"
        f"Principal Security Architect, {sender_org}"
    )

    return send_brevo_email(
        to_email=to_email,
        subject=f"Your live security report for {domain}",
        text_body=body,
        sender_name=sender_name,
        sender_email=sender_email,
        reply_to_email=sender_email,
        include_html=False,
        api_key=api_key,
    )


def run_warm_checkins(dry_run: bool = False) -> int:
    load_env(BASE_DIR / ".env")
    api_key = os.getenv("BREVO_API_KEY", "").strip()
    if not api_key:
        print("[!] BREVO_API_KEY missing; skipping warm clicker check-ins.")
        return 0

    sender_email = os.getenv("WARM_SENDER_EMAIL", "kalen@nomadik.site").strip()
    sender_name = os.getenv("SENDER_NAME", "Kalen Vandenbos").strip()
    sender_org = os.getenv("SENDER_ORG", "Nomadik Security Operations").strip()
    audit_base_url = os.getenv("AUDIT_BASE_URL", "https://nomadik.site/audit").strip()

    clickers = fetch_human_clickers(api_key)
    if not clickers:
        print("[*] No new human clickers found.")
        return 0

    conn = connect_db(DB_PATH, row_factory=True)
    sent_count = 0
    now_iso = datetime.now(timezone.utc).isoformat()

    for email, clicks in clickers.most_common():
        row = conn.execute(
            """
            SELECT id, domain, company_name, prospect_name, status, recommended_tier,
                   ai_hook, dmarc_record, spf_record, outreach_notes
            FROM leads
            WHERE LOWER(COALESCE(contact_email, '')) = ?
               OR LOWER(COALESCE(email, '')) = ?
               OR LOWER(COALESCE(recipient_email, '')) = ?
            LIMIT 1
            """,
            (email, email, email),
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
        if not domain:
            continue
        company = (row["company_name"] or domain).strip()
        prospect_name = (row["prospect_name"] or "").strip()
        recommended_tier = (row["recommended_tier"] or "CORE").strip()
        ai_hook = (row["ai_hook"] or "").strip()
        dmarc_record = (row["dmarc_record"] or "").strip()
        spf_record = (row["spf_record"] or "").strip()

        if dry_run:
            audit_url = _build_audit_url(audit_base_url, domain, recommended_tier)
            print(f"[DRY RUN] Would send warm check-in to {email} ({domain}, {clicks}x clicks) -> {audit_url}")
            sent_count += 1
            continue

        try:
            msg_id = send_plain_checkin(
                api_key,
                email,
                domain,
                company,
                ai_hook,
                prospect_name=prospect_name,
                recommended_tier=recommended_tier,
                dmarc_record=dmarc_record,
                spf_record=spf_record,
                sender_name=sender_name,
                sender_email=sender_email,
                sender_org=sender_org,
                audit_base_url=audit_base_url,
            )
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
    run_warm_checkins(dry_run="--dry-run" in sys.argv)
