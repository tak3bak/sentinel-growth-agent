#!/usr/bin/env python3
"""
Deterministic Lead Scoring Gate for Nomadik Security Operations (leads.db).
Filters non-production subdomains, generic role inboxes, non-commercial TLDs,
and calibrates CORE vs. EMERGENCY_1499 routing with priority queuing.
"""

import os
import sqlite3
from sentinel_core.db import connect_db
from datetime import datetime, timezone

DB_PATH = os.path.expanduser("~/projects/sentinel-growth-agent/leads.db")

GENERIC_PREFIXES = (
    "info@", "support@", "hello@", "sales@", "contact@",
    "help@", "billing@", "noreply@", "no-reply@", "webmaster@",
    "service@", "customerservice@", "hi@", "office@", "team@",
    "frontdesk@", "reception@", "mail@", "enquiries@", "inquiries@",
    "you@", "patient@", "patientcare@", "appointments@", "scheduling@"
)
AI_SAAS_ALLOWED_PREFIXES = ("hello@", "contact@", "support@", "team@", "info@", "help@", "sales@", "privacy@", "business@")
EXECUTIVE_PREFIXES = (
    "ceo@", "founder@", "cto@", "ciso@", "it@", "ops@",
    "security@", "admin@", "owner@", "president@"
)
DECISION_TITLES = (
    "ceo", "founder", "co-founder", "owner", "cto", "ciso",
    "vp", "vice president", "director", "head of", "it ", "security", "principal"
)
NON_PROD_SUBDOMAINS = (
    "staging.", "stg.", "dev.", "test.", "testing.",
    "sandbox.", "beta.", "demo.", "qa.", "uat.", "preview."
)
DISQUALIFY_MARKERS = (
    "domain is for sale", "parked free", "hugedomains", "godaddy", "namecheap parking", "coming soon",
    "under construction", "powered by shopify", "myshopify.com", "account suspended", "aspendental.com", "cloudflare.com",
    "github.com", "gitlab.com", "stripe.com", "fastly.com", "google.com", "microsoft.com",
    "amazon.com", "apple.com", "meta.com", "shopify.com", "sentinel-node-", "edge-gateway-",
    "vault-mesh-", "cloudflaressl.com", "denver.com", "colorado.com", "forbes.com", "baltimoresun.com",
    "sltrib.com", "hellomagazine.com", "b2bnn.com", "thisoldhouse.com", "journalstar.com", "collegefootballnetwork.com",
    "nytimes.com", "wsj.com", "washingtonpost.com", "cnn.com", "reuters.com", "bloomberg.com",
    "techcrunch.com", "theverge.com", "wired.com", "businessinsider.com", "abc15.com", "ameritas.com",
    "assetliving.com", "aurorasolar.com", "banfield.com", "bestlawyers.com", "bitwarden.com", "boulderchamber.com",
    "capitalbankmd.com", "care.com", "ceoworld.biz", "companydata.com", "cpadirectory.com", "dailykos.com",
    "downeybrand.com", "echo.com", "freemanspogli.com", "future.loans", "hauteliving.com", "homeriver.com",
    "huffpost.com", "ipropertymanagement.com", "labusinessjournal.com", "ledcor.com", "legalzoom.com", "mcdonaldhopkins.com",
    "mclaneco.com", "medvet.com", "newsweek.com", "nypost.com", "oldrepublictitle.com", "palmetto.com",
    "pets.care", "pitchbook.com", "runpod.io", "rxo.com", "saundersinc.com", "stewart.com",
    "swinerton.com", "theorg.com", "transwestern.com", "upcounsel.com", "verily.com", "wealthofgeeks.com",
    "wellnessliving.com", "wyff4.com", "zoominfo.com",
)


def get_conn() -> sqlite3.Connection:
    conn = connect_db(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=30000;")
    return conn


def best_email(row: dict) -> str:
    for col in ("contact_email", "email", "recipient_email"):
        val = (row.get(col) or "").strip().lower()
        if val and "@" in val:
            return val
    return ""


def score_and_gate_lead(row: dict) -> tuple[int, str, str, str | None]:
    domain = (row.get("domain") or "").strip().lower()
    email = best_email(row)
    title = (row.get("prospect_title") or "").strip().lower()
    recon = (row.get("recon_summary") or "").lower()
    findings = f"{row.get('findings') or ''} {row.get('findings_json') or ''}".lower()
    spf = (row.get("spf_record") or "").strip().lower()
    dmarc = (row.get("dmarc_record") or "").strip().lower()
    ai_sev = (row.get("highest_severity") or "").strip().lower()
    ai_bullets = (row.get("outreach_bullets_json") or "").lower()
    profile = os.getenv("TARGET_PROFILE", "").strip().lower()
    if not profile:
        env_file = os.path.expanduser("~/projects/sentinel-growth-agent/.env")
        if os.path.exists(env_file):
            for _l in open(env_file, encoding="utf-8"):
                if _l.strip().startswith("TARGET_PROFILE="):
                    profile = _l.split("=", 1)[1].strip().strip('"').strip("'").lower()
                    break
        profile = profile or "smb"
    is_ai_mode = profile in {"ai", "ai_saas", "mcp", "saas"}

    # 1. Hard Disqualification Gates
    if not email:
        return 0, "DISQUALIFIED", "NONE", "no_contact_email"
    if domain.endswith((".org", ".edu", ".gov", ".mil")):
        return 0, "DISQUALIFIED", "NONE", "non_commercial_tld"
    if any(domain.startswith(sub) or f".{sub}" in domain for sub in NON_PROD_SUBDOMAINS):
        return 0, "DISQUALIFIED", "NONE", "non_prod_subdomain"

    is_ai_shared_inbox = is_ai_mode and any(email.startswith(p) for p in AI_SAAS_ALLOWED_PREFIXES)
    if any(email.startswith(p) for p in GENERIC_PREFIXES) and not is_ai_shared_inbox:
        return 10, "DISQUALIFIED", "NONE", "generic_inbox_only"
    if any(m in recon or m in domain for m in DISQUALIFY_MARKERS):
        return 0, "DISQUALIFIED", "NONE", "parked_or_excluded_platform"

    score = 0

    # 2. Commercial & Active Mail Infrastructure Viability (Max 35 pts)
    if "include:_spf.google.com" in spf or "protection.outlook.com" in spf:
        score += 20
    elif spf:
        score += 10

    commercial_signals = (
        "/login", "/portal", "/app", "stripe", "hubspot",
        "intercom", "saas", "api", "platform", "mcp", "agent", "llm"
    )
    if any(sig in recon or sig in ai_bullets for sig in commercial_signals):
        score += 15
    elif recon.strip() or is_ai_mode:
        score += 10

    # 3. Severity & Monetization Routing (Max 40 pts)
    combined_issues = f"{findings} {ai_bullets}"
    true_emergency = (
        "exposed_env", "exposed_git", "open_admin", "debug_enabled",
        "exposed_api", "subdomain_takeover", "dangling_cname",
        "exposed_s3", "open_bucket", "exposed_backup", "sql_dump",
        "unauthenticated_webhook", "secret_key", "api_key_exposed",
        "spf_permerror", "spoofable_domain", "rce", "critical",
        "unauthenticated mcp", "stdio_subprocess", "wildcard_oauth"
    )
    dmarc_gap = (not dmarc) or ("p=none" in dmarc) or ("missing_dmarc" in combined_issues)
    med_sev = ("cors", "spf", "csp", "hsts", "header", "mcp", "ssl", "tls")

    infra_issues = findings if ai_sev == "low" else combined_issues
    if ai_sev in ("critical", "high") or any(s in infra_issues for s in true_emergency):
        score += 40
        tier = "EMERGENCY_1499"
    elif dmarc_gap or any(s in combined_issues for s in med_sev) or is_ai_mode:
        score += 30
        tier = "CORE"
    else:
        return score, "DISQUALIFIED", "NONE", "no_monetizable_finding"

    # 4. Decision-Maker Reachability (Max 25 pts)
    is_role_alias = any(email.startswith(p) for p in EXECUTIVE_PREFIXES)
    if is_ai_shared_inbox:
        score += 18
    elif not is_role_alias:
        score += 25  # Named individual decision-maker inbox
    elif any(t in title for t in DECISION_TITLES):
        score += 22
    else:
        score += 20  # Role alias (admin@, it@, etc.)

    # Guarantee EMERGENCY_1499 leads always pass the QUEUED threshold (>= 60)
    if tier == "EMERGENCY_1499":
        score = max(score, 85)
    elif is_ai_mode and tier == "CORE":
        score = max(score, 62)

    status = "QUEUED" if score >= 60 else "LOW_PRIORITY"
    return score, status, tier, None


def run_backfill_and_triage() -> None:
    conn = get_conn()
    try:
        rows = conn.execute("""
            SELECT l.*, a.highest_severity, a.outreach_bullets_json
            FROM leads l
            LEFT JOIN ai_posture_audits a ON l.domain = a.domain;
        """).fetchall()

        now_iso = datetime.now(timezone.utc).isoformat()
        counts = {"QUEUED": 0, "LOW_PRIORITY": 0, "DISQUALIFIED": 0, "SKIPPED_ACTIVE": 0}
        skip_statuses = {
            "CONTACTED", "DISPATCHED",
            "DISPATCHED_ACTIVE", "SENT", "REPLIED", "CONVERTED"
        }

        for r in rows:
            row_dict = dict(r)
            cur_status = (row_dict.get("status") or "").strip().upper()
            if cur_status in skip_statuses or int(row_dict.get("sequence_step") or 0) >= 1:
                counts["SKIPPED_ACTIVE"] += 1
                continue

            score, new_status, tier, dq_reason = score_and_gate_lead(row_dict)
            if cur_status == "MONETIZED_OUTREACH" and new_status == "QUEUED":
                new_status = "MONETIZED_OUTREACH"
                counts["SKIPPED_ACTIVE"] += 1
            else:
                counts[new_status] += 1

            conn.execute(
                """
                UPDATE leads
                SET lead_score = ?, status = ?, recommended_tier = ?,
                    disqualify_reason = ?, triaged_at = ?, updated_at = ?
                WHERE id = ?;
                """,
                (score, new_status, tier, dq_reason, now_iso, now_iso, row_dict["id"])
            )

        conn.commit()
    finally:
        conn.close()
    print(f"[DONE] Triage Summary: {counts}")


if __name__ == "__main__":
    run_backfill_and_triage()
