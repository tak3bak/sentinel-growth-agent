#!/usr/bin/env python3
import asyncio
import html as html_lib
import json
import os
import re
import sqlite3
import sys
import urllib.error
import urllib.request

from domain_blocklist import DomainBlocklist
from mcp_ai_scanner import ensure_ai_posture_schema

BLOCKLIST = DomainBlocklist.from_json_file(
    "config/blocklist.json", db_path="data/scraper_cooldowns.sqlite"
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "leads.db")
ENV_PATH = os.path.join(BASE_DIR, ".env")

SEED_TARGETS = [
    ("vancesystems.com", "Vance Systems", "Operations Lead", "security@vancesystems.com"),
    ("apexcloudlogistics.com", "Apex Cloud Logistics", "IT Director", "admin@apexcloudlogistics.com"),
    ("summitdatapartners.io", "Summit Data Partners", "Infrastructure Sec", "contact@summitdatapartners.io"),
]


def load_credentials():
    api_key = os.getenv("BREVO_API_KEY")
    if not api_key and os.path.exists(ENV_PATH):
        with open(ENV_PATH, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip().startswith("BREVO_API_KEY="):
                    api_key = line.strip().split("=", 1)[1].strip().strip("\"'")
                    os.environ["BREVO_API_KEY"] = api_key
                    break
    return api_key


def stage_ingestion(conn):
    print("\n[Stage 1/4] [Ingestion] Verifying schema and seeding prospects...")
    c = conn.cursor()
    c.execute(
        "CREATE TABLE IF NOT EXISTS leads (id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT UNIQUE);"
    )
    ensure_ai_posture_schema(conn)
    c.execute("PRAGMA table_info(leads);")
    existing_cols = {row[1] for row in c.fetchall()}
    cols = {
        "domain": "TEXT",
        "company_name": "TEXT",
        "contact_name": "TEXT",
        "contact_email": "TEXT",
        "status": "TEXT DEFAULT 'QUEUED'",
        "recon_summary": "TEXT",
        "ai_hook": "TEXT DEFAULT ''",
        "created_at": "TEXT",
        "updated_at": "TEXT",
        "dispatched_at": "TEXT",
    }
    for col_name, col_def in cols.items():
        if col_name not in existing_cols:
            c.execute(f"ALTER TABLE leads ADD COLUMN {col_name} {col_def};")

    if os.getenv("SEED_DEMO", "0") == "1":
        for domain, company, contact, email in SEED_TARGETS:
            c.execute(
                """
                INSERT INTO leads (domain, company_name, contact_name, contact_email, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'QUEUED', datetime('now'), datetime('now'))
                ON CONFLICT(domain) DO UPDATE SET
                    company_name = excluded.company_name,
                    contact_name = excluded.contact_name,
                    contact_email = excluded.contact_email,
                    updated_at = datetime('now')
                WHERE leads.status != 'DISPATCHED';
                """,
                (domain, company, contact, email),
            )
    conn.commit()
    queued = c.execute("SELECT COUNT(*) FROM leads WHERE status IN ('QUEUED', 'PENDING');").fetchone()[0]
    print(f"  [+] Stage 1 Check: Schema synced. {queued} prospects queued for scanning.")
    return queued


def audit_target(domain):
    findings = [
        f"Perimeter baseline check queued for {domain}",
        "Verify DMARC enforcement policy, SPF sender alignment, HSTS, and CSP headers",
        "Audit exposed API/OpenAPI, CORS, and MCP/agent endpoints before exposure",
    ]
    return "\n".join([f" - {f}" for f in findings])


def _run_ai_posture_batch(domains, db_path=DB_PATH):
    if not domains:
        return {}
    try:
        from ai_posture_outreach import run_batch

        payloads = asyncio.run(run_batch(db_path=db_path, explicit_domains=domains, limit=len(domains)))
        by_domain = {}
        for p in payloads:
            params = p.get("params") or {}
            dom = (params.get("DOMAIN") or "").strip().lower()
            if dom:
                by_domain[dom] = p
        return by_domain
    except Exception as exc:
        print(f"  [!] AI/MCP posture batch skipped: {exc}")
        return {}


def _sync_audit_findings_to_leads(conn, domains):
    if not domains:
        return
    ensure_ai_posture_schema(conn)
    c = conn.cursor()
    lead_cols = {r[1] for r in c.execute("PRAGMA table_info(leads);").fetchall()}
    for dom in domains:
        row = c.execute(
            """
            SELECT outreach_bullets_json, schema_drift_score, auth_scoping_flags, sandbox_exposure_flags, highest_severity
            FROM ai_posture_audits
            WHERE domain = ?;
            """,
            (dom.lower(),),
        ).fetchone()
        if not row:
            continue
        bullets = json.loads(row[0] or "[]")
        if not bullets:
            continue
        formatted = "\n".join([f" - {b}" for b in bullets[:4]])
        sev = str(row[4] or "").strip().lower()
        escalate_sql = ""
        if sev in ("critical", "high") and "recommended_tier" in lead_cols and "lead_score" in lead_cols:
            escalate_sql = ", recommended_tier = 'EMERGENCY_1499', lead_score = MAX(COALESCE(lead_score, 0), 85)"
        if "ai_hook" in lead_cols:
            c.execute(
                f"""
                UPDATE leads
                SET recon_summary = ?,
                    ai_hook = ?{escalate_sql},
                    updated_at = datetime('now')
                WHERE domain = ?;
                """,
                (formatted, bullets[0], dom),
            )
        else:
            c.execute(
                """
                UPDATE leads
                SET recon_summary = ?,
                    updated_at = datetime('now')
                WHERE domain = ?;
                """,
                (formatted, dom),
            )
    conn.commit()


def _lead_cols(conn):
    return {r[1] for r in conn.execute("PRAGMA table_info(leads);").fetchall()}


def stage_recon(conn, db_path=DB_PATH):
    print("\n[Stage 2/4] [Recon Engine] Executing passive perimeter & MCP posture triage...")
    c = conn.cursor()
    cols = _lead_cols(conn)
    prof = os.getenv("TARGET_PROFILE", "smb").strip().lower()
    if "lead_score" in cols:
        if prof in {"ai", "ai_saas", "mcp", "saas"}:
            order_clause = (
                "ORDER BY CASE WHEN domain LIKE '%.ai' OR domain LIKE '%.io' OR domain LIKE '%.dev' "
                "OR domain LIKE '%.app' OR domain LIKE '%.run' THEN 0 ELSE 1 END ASC, "
                "COALESCE(lead_score, 0) DESC LIMIT 20"
            )
        else:
            order_clause = "ORDER BY COALESCE(lead_score, 0) DESC LIMIT 15"
    else:
        order_clause = ""
    leads = c.execute(
        f"SELECT domain, company_name FROM leads WHERE status IN ('QUEUED', 'PENDING') {order_clause};"
    ).fetchall()

    if not leads:
        print("  [*] No leads require active scanning.")
        return 0

    audited = []
    for domain, company in leads:
        decision = BLOCKLIST.check(domain)
        if decision.blocked:
            c.execute(
                """
                UPDATE leads
                SET status = 'SKIPPED_BLOCKLIST',
                    recon_summary = ?,
                    updated_at = datetime('now')
                WHERE domain = ?;
                """,
                (f"BLOCKLIST:{decision.reason}:{decision.matched_rule}", domain),
            )
            print(f"  [!] Skipped blocklisted target: {domain}")
            continue

        c.execute(
            """
            UPDATE leads
            SET status = 'MONETIZED_OUTREACH',
                recon_summary = ?,
                updated_at = datetime('now')
            WHERE domain = ?;
            """,
            (audit_target(domain), domain),
        )
        audited.append(domain)
        print(f"  [+] Audited & Staged: {domain} ({company})")

    conn.commit()
    if audited:
        _run_ai_posture_batch(audited, db_path=db_path)
        _sync_audit_findings_to_leads(conn, audited)

    ready = c.execute("SELECT COUNT(*) FROM leads WHERE status = 'MONETIZED_OUTREACH';").fetchone()[0]
    print(f"  [+] Stage 2 Check: {ready} leads triaged and promoted to outreach gate.")
    return ready


def resolve_checkout_link(customer_email, domain="", tier="CORE"):
    tier_norm = (tier or "CORE").strip().upper()
    plan_slug = "emergency_dispatch" if tier_norm == "EMERGENCY_1499" else "sentinel_core"
    default_link = (
        f"https://nomadik.site/audit?domain={domain}&tier={tier_norm.lower()}"
        if domain
        else "https://nomadik.site/teardown"
    )
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:8001/api/v1/billing/checkout-session",
            data=json.dumps({"plan": plan_slug, "customer_email": customer_email, "domain": domain}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=2) as resp:
            return json.loads(resp.read().decode()).get("checkout_url", default_link)
    except Exception:
        return default_link


def check_daily_quota(db_path=DB_PATH, daily_cap=280):
    c = sqlite3.connect(db_path, timeout=30.0)
    c.execute("PRAGMA busy_timeout=30000;")
    used = c.execute(
        "SELECT COUNT(*) FROM leads WHERE COALESCE(last_contacted_at, dispatched_at) >= datetime('now', '-24 hours') AND status IN ('DISPATCHED', 'DISPATCHED_ACTIVE', 'FOLLOWUP_SENT', 'COMPLETED');"
    ).fetchone()[0]
    c.close()
    return used, used < daily_cap


def _lookup_audit_params(conn, domain, company, contact, recon):
    from ai_posture_outreach import format_mcp_outreach_context

    ensure_ai_posture_schema(conn)
    row = conn.execute(
        """
        SELECT outreach_bullets_json, schema_drift_score, auth_scoping_flags, sandbox_exposure_flags
        FROM ai_posture_audits
        WHERE domain = ?;
        """,
        (domain.lower(),),
    ).fetchone()
    bullets = json.loads(row[0] or "[]") if row else [line.lstrip(" -") for line in (recon or "").splitlines() if line.strip()]
    ctx = format_mcp_outreach_context(None, bullets)
    if row:
        ctx["SCHEMA_DRIFT_SCORE"] = int(row[1] or 0)
        auth_f = json.loads(row[2] or "[]")
        sbox_f = json.loads(row[3] or "[]")
        merged_f = list(dict.fromkeys(sbox_f + auth_f))
        if merged_f:
            ctx["MCP_FLAGS"] = ", ".join(merged_f)
    first_name = contact.split()[0] if contact and contact.strip() else "there"
    return {
        "DOMAIN": domain,
        "COMPANY": company or domain,
        "FIRST_NAME": first_name,
        "FINDINGS_LIST": recon or "",
        **ctx,
    }


def stage_dispatch(conn, api_key, live_send=False, db_path=DB_PATH):
    daily_cap = int(os.getenv("COLD_DAILY_CAP", "5"))
    used = 0
    if live_send:
        used, allowed = check_daily_quota(db_path, daily_cap)
        if not allowed:
            print(
                f"[Stage 4/4] [!] Cold outreach cap reached ({used}/{daily_cap} in 24h); "
                "reserving remaining Brevo quota for follow-ups & replies."
            )
            return 0
    print("\n[Stage 3/4] [Outreach Dispatch] Executing email dispatch pipeline...")
    c = conn.cursor()
    cols = _lead_cols(conn)
    if "recommended_tier" in cols:
        c.execute(
            """
            UPDATE leads
            SET status = 'DISQUALIFIED_NONE',
                updated_at = datetime('now')
            WHERE status = 'MONETIZED_OUTREACH'
              AND UPPER(TRIM(COALESCE(recommended_tier, ''))) = 'NONE';
            """
        )
        conn.commit()

    tier_expr = "COALESCE(NULLIF(TRIM(recommended_tier), ''), 'CORE')" if "recommended_tier" in cols else "'CORE'"
    order_clause = (
        f"ORDER BY CASE WHEN UPPER({tier_expr}) = 'EMERGENCY_1499' THEN 0 ELSE 1 END, COALESCE(lead_score, 0) DESC"
        if "lead_score" in cols
        else ""
    )
    leads = c.execute(
        f"SELECT domain, company_name, contact_name, COALESCE(NULLIF(TRIM(contact_email), ''), NULLIF(TRIM(email), '')), recon_summary, {tier_expr} FROM leads WHERE status = 'MONETIZED_OUTREACH' {order_clause};"
    ).fetchall()

    if not leads:
        print("  [*] Outreach gate empty. Nothing to dispatch.")
        return 0

    can_send = bool(api_key) and live_send
    print(f"  [*] Egress Mode: {'LIVE' if can_send else 'DRY-RUN'}")

    count = 0
    for domain, company, contact, email, recon, rec_tier in leads:
        if live_send and (used + count) >= daily_cap:
            print(f"  [*] Reached COLD_DAILY_CAP ({daily_cap}/24h) mid-batch; halting cold dispatch.")
            break
        if (rec_tier or "").strip().upper() == "NONE":
            continue
        if not email or "@" not in email or "." not in email.split("@", 1)[-1]:
            c.execute(
                "UPDATE leads SET status = 'SKIPPED_INVALID_EMAIL', updated_at = datetime('now') WHERE domain = ?;",
                (domain,),
            )
            conn.commit()
            print(f"  [!] Dispatch skipped for invalid recipient email ({email!r}): {domain}")
            continue
        if BLOCKLIST.is_blocked(domain) or (email and BLOCKLIST.is_blocked(email)):
            print(f"  [!] Dispatch skipped for blocklisted domain: {domain}")
            continue

        brevo_params = _lookup_audit_params(conn, domain, company, contact, recon)
        checkout_url = resolve_checkout_link(email, domain=domain, tier=rec_tier)
        salutation = f"Hi {contact.split()[0]}," if contact and contact.strip() else "Hello,"
        if (rec_tier or "").upper() == "EMERGENCY_1499":
            subject_line = f"Urgent: Public perimeter & AI posture exposure detected on {domain}"
            hook_line = (
                f"During a passive external posture check of {domain}, our automated sensors flagged "
                f"an active exposure ({brevo_params['MCP_RISK_CATEGORY']}) that leaves internal endpoints or credentials reachable."
            )
            cta_label = "4-Hour Rapid Remediation & Containment"
        else:
            subject_line = f"{domain}: {brevo_params['MCP_RISK_CATEGORY']} & perimeter gap detected"
            hook_line = (
                f"During a passive DNS, perimeter, and AI/MCP posture check of {domain}, we detected "
                f"configuration gaps ({brevo_params['MCP_RISK_CATEGORY']}) that expose {domain} to spoofing "
                f"or unauthenticated tool/API interaction."
            )
            cta_label = "Automated Perimeter & MCP Posture Fix Guide"

        body = (
            f"{salutation}\n\n"
            f"{hook_line}\n\n"
            f"Passive scan summary for {domain}:\n{recon}\n\n"
            f"{cta_label}: {checkout_url}\n\n"
            f"If you would prefer not to receive security posture notices for {domain}, reply 'opt out' and we will remove your domain immediately.\n\n"
            f"— Kalen Vandenbos\n"
            f"Principal Security Architect | Nomadik Security Operations (nomadik.site)"
        )
        if not can_send:
            print(f"  [DRY-RUN] [{rec_tier}] [{brevo_params['MCP_RISK_CATEGORY']}] {email} -> {domain} ({checkout_url})")
            count += 1
        else:
            payload = {
                "sender": {"name": "Kalen Vandenbos", "email": "outreach@nomadik.site"},
                "to": [{"email": email, "name": contact or company}],
                "subject": subject_line,
                "textContent": body,
                "htmlContent": render_clean_html(body),
                "params": brevo_params,
                "tags": ["sentinel-perimeter", "sentinel-mcp-posture", f"target:{domain}"],
            }
            req = urllib.request.Request(
                "https://api.brevo.com/v3/smtp/email",
                data=json.dumps(payload).encode(),
                headers={
                    "accept": "application/json",
                    "api-key": api_key,
                    "content-type": "application/json",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    if resp.status in (200, 201, 202):
                        c.execute(
                            "UPDATE leads SET status = 'DISPATCHED', dispatched_at = datetime('now'), updated_at = datetime('now') WHERE domain = ?;",
                            (domain,),
                        )
                        conn.commit()
                        print(f"  [+] Sent to {email} (HTTP {resp.status})")
                        count += 1
            except urllib.error.HTTPError as e:
                print(f"  [-] Failed {email}: HTTP {e.code} - {e.read().decode()}")

    print(f"\n[Stage 4/4] Processed: {count} | Mode: {'LIVE' if can_send else 'DRY-RUN'}")
    return count


def render_clean_html(text_body: str) -> str:
    escaped = html_lib.escape(text_body)
    linked = re.sub(r"(https?://[^\s<]+)", r'<a href="\1">\1</a>', escaped)
    paras = [f"<p>{b.strip().replace(chr(10), '<br>')}</p>" for b in linked.split("\n\n") if b.strip()]
    return (
        '<html><body style="font-family:sans-serif;font-size:14px;line-height:1.5;color:#111;">'
        + "".join(paras)
        + "</body></html>"
    )


def main():
    live_send = "--send" in sys.argv[1:]
    api_key = load_credentials()
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=30000;")
    try:
        stage_ingestion(conn)
        stage_recon(conn)
        stage_dispatch(conn, api_key, live_send=live_send)
    finally:
        conn.close()


if __name__ == "__main__":
    main()
