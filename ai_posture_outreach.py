#!/usr/bin/env python3
from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

import httpx

from domain_blocklist import DomainBlocklist
from sentinel_core.db import connect_db
from sentinel_core.perimeter import check_perimeter_posture
from mcp_ai_scanner import (
    AsyncMcpAiScanner,
    DomainAuditResult,
    ensure_ai_posture_schema,
    normalize_domain,
    save_results_to_sqlite,
)

BLOCKLIST = DomainBlocklist.from_json_file(
    "config/blocklist.json", db_path="data/scraper_cooldowns.sqlite"
)

NOMADIK_SITE_URL = "https://nomadik.site/teardown"
BRIEFING_URL = "https://nomadik.site/blog/governed-ai-mcp-security-boundaries"
DNS_BRIEFING_URL = "https://nomadik.site/blog/api-dns-drift-exposure-monitoring"
AI_MCP_KEYWORDS: tuple[str, ...] = (
    "mcp", "model context protocol", "ai ", "llm", "agent",
    "tool", "sse", "openapi", "swagger", "graphql", "cors",
    "schema", "oauth", "sandbox", "stdio", "loopback",
)
SENDER_EMAIL = "outreach@nomadik.site"

EXCLUDED_DOMAINS: set[str] = {"nomadik.site"}
EXCLUDED_LOCAL_PARTS: set[str] = {
    "security",
    "abuse",
    "postmaster",
    "hostmaster",
    "noc",
    "noreply",
    "no-reply",
}
ALREADY_CONTACTED_STATUSES: set[str] = {
    "dispatched",
    "dispatched_active",
    "sent",
    "contacted",
    "converted",
}


def _is_commercial_lead(domain: str, email: str, status: str) -> bool:
    if not domain or domain in EXCLUDED_DOMAINS:
        return False
    if BLOCKLIST.is_blocked(domain) or (email and BLOCKLIST.is_blocked(email)):
        return False
    if status.lower() in ALREADY_CONTACTED_STATUSES:
        return False
    if email and "@" in email:
        local_part = email.split("@", 1)[0].strip().lower()
        if local_part in EXCLUDED_LOCAL_PARTS:
            return False
    return True


def _ensure_audits_table(conn: sqlite3.Connection) -> None:
    ensure_ai_posture_schema(conn)


def _lookup_leads_by_domains(db_path: str, domains: list[str]) -> dict[str, dict[str, str]]:
    if not domains:
        return {}
    conn = connect_db(db_path)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "leads" not in tables:
            return {}
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(leads)").fetchall()}
        if "domain" not in cols:
            return {}

        select_cols = ["domain"]
        for optional in ("email", "contact_email", "first_name", "company", "company_name", "status"):
            if optional in cols:
                select_cols.append(optional)

        rows = conn.execute(
            f"SELECT {', '.join(select_cols)} FROM leads WHERE domain IS NOT NULL AND TRIM(domain) != ''"
        ).fetchall()

        target_set = {normalize_domain(d) for d in domains if normalize_domain(d)}
        matched: dict[str, dict[str, str]] = {}
        for row in rows:
            dom = normalize_domain(str(row["domain"]))
            if dom not in target_set or dom in matched:
                continue
            email = ""
            for em_col in ("email", "contact_email"):
                if em_col in cols and row[em_col]:
                    email = str(row[em_col]).strip().lower()
                    break
            company = dom
            for co_col in ("company_name", "company"):
                if co_col in cols and row[co_col]:
                    company = str(row[co_col]).strip()
                    break
            first_name = (
                str(row["first_name"]).strip()
                if "first_name" in cols and row["first_name"]
                else "there"
            )
            status = str(row["status"]).strip() if "status" in cols and row["status"] else ""
            matched[dom] = {
                "domain": dom,
                "email": email,
                "first_name": first_name,
                "company": company,
                "status": status,
            }
        return matched
    finally:
        conn.close()


def load_pending_domains(
    db_path: str = "leads.db",
    limit: int = 25,
    force_rescan: bool = False,
) -> list[dict[str, str]]:
    conn = connect_db(db_path)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_audits_table(conn)
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "leads" not in tables:
            return []

        cols = {r["name"] for r in conn.execute("PRAGMA table_info(leads)").fetchall()}
        if "domain" not in cols:
            return []

        audited_domains: set[str] = set()
        if not force_rescan:
            audited_domains = {
                normalize_domain(str(r["domain"]))
                for r in conn.execute("SELECT domain FROM ai_posture_audits").fetchall()
                if r["domain"]
            }

        select_cols = ["domain"]
        for optional in ("email", "contact_email", "first_name", "company", "company_name", "status"):
            if optional in cols:
                select_cols.append(optional)

        rows = conn.execute(
            f"""
            SELECT {", ".join(select_cols)}
            FROM leads
            WHERE domain IS NOT NULL AND TRIM(domain) != ''
            """
        ).fetchall()

        seen: set[str] = set()
        prioritized: list[dict[str, str]] = []
        fallback: list[dict[str, str]] = []

        for row in rows:
            dom = normalize_domain(str(row["domain"]))
            if not dom or dom in seen or dom in audited_domains:
                continue

            email = ""
            for em_col in ("email", "contact_email"):
                if em_col in cols and row[em_col]:
                    email = str(row[em_col]).strip().lower()
                    break

            status = str(row["status"]).strip() if "status" in cols and row["status"] else ""
            first_name = (
                str(row["first_name"]).strip()
                if "first_name" in cols and row["first_name"]
                else "there"
            )
            company = dom
            for co_col in ("company_name", "company"):
                if co_col in cols and row[co_col]:
                    company = str(row[co_col]).strip()
                    break

            if not _is_commercial_lead(dom, email, status):
                continue

            seen.add(dom)
            lead_record = {
                "domain": dom,
                "email": email,
                "first_name": first_name,
                "company": company,
                "status": status,
            }

            if email:
                prioritized.append(lead_record)
            else:
                fallback.append(lead_record)

        return (prioritized + fallback)[:limit]
    finally:
        conn.close()


def _extract_bullets(audit: Any) -> list[str]:
    if audit is None:
        return []
    if isinstance(audit, list):
        return [str(x) for x in audit if x]
    if hasattr(audit, "outreach_bullets") and callable(audit.outreach_bullets):
        try:
            bullets = audit.outreach_bullets(limit=4)
            if isinstance(bullets, list):
                return [str(x) for x in bullets if x]
        except Exception:
            pass
    return []


def _audit_val(audit: Any, key: str, default: Any = None) -> Any:
    if audit is None:
        return default
    if isinstance(audit, dict):
        return audit.get(key, default)
    return getattr(audit, key, default)


def format_mcp_outreach_context(
    audit: Any,
    bullets: list[str],
) -> dict[str, Any]:
    """Derive Brevo template params for MCP posture findings (schema drift, auth scoping, sandbox exposure)."""
    import re as _re

    schema_drift_score = 0
    schema_hash = ""
    schema_drift_flags: list[str] = []
    auth_scoping_flags: list[str] = []
    sandbox_exposure_flags: list[str] = []
    mcp_summaries: list[str] = []

    relevant_categories = {
        "mcp_exposure",
        "mcp_schema_drift",
        "mcp_auth_scoping",
        "mcp_sandbox_exposure",
        "ai_manifest",
        "permissive_cors",
    }

    if audit is not None:
        schema_drift_score = int(_audit_val(audit, "schema_drift_score", 0) or 0)
        schema_hash = str(_audit_val(audit, "schema_hash", "") or "").strip()
        schema_drift_flags = list(_audit_val(audit, "schema_drift_flags", None) or [])
        auth_scoping_flags = list(_audit_val(audit, "auth_scoping_flags", None) or [])
        sandbox_exposure_flags = list(_audit_val(audit, "sandbox_exposure_flags", None) or [])
        for f in _audit_val(audit, "findings", None) or []:
            cat = f.get("category") if isinstance(f, dict) else getattr(f, "category", "")
            summ = f.get("summary") if isinstance(f, dict) else getattr(f, "summary", "")
            if cat in relevant_categories and summ:
                cleaned = _re.sub(r"^\[(?:HIGH|MEDIUM|LOW|INFO|CRITICAL)\]\s*", "", str(summ).strip())
                if cleaned:
                    mcp_summaries.append(cleaned)

    categories: list[str] = []
    joined_bullets = " ".join(str(b).lower() for b in bullets)

    if (
        sandbox_exposure_flags
        or any(
            kw in joined_bullets
            for kw in (
                "sandbox",
                "stdio",
                "loopback",
                "allow-credentials",
                "origin reflection",
                "wildcard cors",
            )
        )
    ):
        categories.append("Sandbox & Network Exposure")

    if auth_scoping_flags or any(
        kw in joined_bullets
        for kw in ("oauth", "unauthenticated mcp", "scope", "www-authenticate")
    ):
        categories.append("Authentication & Token Scoping")

    if schema_drift_flags or schema_drift_score > 0 or any(
        kw in joined_bullets for kw in ("schema", "listchanged")
    ):
        categories.append("Tool Schema Drift")

    if not categories:
        if any(kw in joined_bullets for kw in AI_MCP_KEYWORDS):
            categories.append("AI / MCP Endpoint Exposure")
        else:
            categories.append("Perimeter & DNS Posture")

    if schema_drift_score > 0 and not schema_hash and not mcp_summaries:
        mcp_summaries.append(
            "MCP server advertises dynamic tool updates (tools.listChanged) without a pinned tool-schema snapshot hash"
        )

    all_flags = list(dict.fromkeys(sandbox_exposure_flags + auth_scoping_flags + schema_drift_flags))
    deduped_summaries = list(dict.fromkeys(mcp_summaries))
    fallback_bullet = _re.sub(
        r"^\[(?:HIGH|MEDIUM|LOW|INFO|CRITICAL)\]\s*",
        "",
        (bullets[0] if bullets else "No active MCP posture issues detected.").strip(),
    )
    mcp_summary_text = (
        "; ".join(deduped_summaries[:3])
        if deduped_summaries
        else fallback_bullet
    )

    return {
        "MCP_RISK_CATEGORY": " + ".join(categories),
        "MCP_FINDING_SUMMARY": mcp_summary_text,
        "SCHEMA_DRIFT_SCORE": schema_drift_score,
        "MCP_FLAGS": ", ".join(all_flags) if all_flags else "none",
    }


def _select_briefing_url(bullets: list[str]) -> tuple[str, bool]:
    joined = " ".join(str(b).lower() for b in bullets)
    has_ai_mcp = any(kw in joined for kw in AI_MCP_KEYWORDS)
    return (BRIEFING_URL, True) if has_ai_mcp else (DNS_BRIEFING_URL, False)


def build_brevo_payload(lead, audit=None, domain=None, combined_bullets=None):
    target_domain = normalize_domain(domain or lead.get("domain", ""))
    recipient_email = (lead.get("email") or "").strip().lower()
    if not target_domain:
        return None
    if BLOCKLIST.is_blocked(target_domain) or (recipient_email and BLOCKLIST.is_blocked(recipient_email)):
        return None
    bullets = combined_bullets if combined_bullets is not None else _extract_bullets(audit)
    if not bullets:
        return None

    import re as _re

    nl = chr(10)
    top_bullets = [
        _re.sub(r"^\[(?:HIGH|MEDIUM|LOW|INFO|CRITICAL)\]\s*", "", str(b).strip())
        for b in bullets[:4]
    ]
    briefing_url, is_ai_mcp = _select_briefing_url(top_bullets)
    mcp_ctx = format_mcp_outreach_context(audit, top_bullets)
    formatted_bullets = (nl + "- ").join([""] + top_bullets).strip()
    first_name = lead.get("first_name") or "there"
    company = lead.get("company") or target_domain

    if is_ai_mcp:
        intro_line = (
            f"Perimeter and AI/MCP posture review ({mcp_ctx['MCP_RISK_CATEGORY']}) "
            f"for {target_domain} ({company}) flagged:"
        )
        subject_line = f"{target_domain} - {mcp_ctx['MCP_RISK_CATEGORY']} findings"
    else:
        intro_line = f"External DNS and web-security posture review for {target_domain} ({company}) flagged:"
        subject_line = f"{target_domain} - DNS & web-header drift findings"

    text_body = nl.join([
        f"Hi {first_name},",
        "",
        intro_line,
        formatted_bullets,
        "",
        f"Engineering note: {briefing_url}",
        "72-Hour External Exposure & AI Posture Teardown ($299, 100% credited or refunded): https://nomadik.site/teardown",
        "",
        "-- Kalen Vandenbos, Nomadik Security Operations",
    ])
    payload = {
        "sender": {"name": "Kalen Vandenbos", "email": SENDER_EMAIL},
        "subject": subject_line,
        "textContent": text_body,
        "params": {
            "DOMAIN": target_domain,
            "COMPANY": company,
            "FIRST_NAME": first_name,
            "FINDINGS_LIST": formatted_bullets,
            "BRIEFING_URL": briefing_url,
            "SITE_URL": NOMADIK_SITE_URL,
            "MCP_RISK_CATEGORY": mcp_ctx["MCP_RISK_CATEGORY"],
            "MCP_FINDING_SUMMARY": mcp_ctx["MCP_FINDING_SUMMARY"],
            "SCHEMA_DRIFT_SCORE": mcp_ctx["SCHEMA_DRIFT_SCORE"],
            "MCP_FLAGS": mcp_ctx["MCP_FLAGS"],
        },
    }
    if recipient_email:
        payload["to"] = [{"email": recipient_email, "name": lead.get("first_name", "")}]
    return payload


def _derive_highest_severity(ai_audit: DomainAuditResult | None, combined_bullets: list[str]) -> str | None:
    if ai_audit is not None:
        direct = getattr(ai_audit, "highest_severity", None)
        if isinstance(direct, str) and direct.strip():
            return direct.strip().lower()
        findings = getattr(ai_audit, "findings", None) or []
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        best_label = None
        best_score = -1
        for item in findings:
            sev = item.get("severity") if isinstance(item, dict) else getattr(item, "severity", None)
            if isinstance(sev, str):
                low = sev.strip().lower()
                score = rank.get(low, -1)
                if score > best_score:
                    best_score = score
                    best_label = low
        if best_label:
            return best_label
    return "medium" if combined_bullets else None


def _persist_combined_bullets(
    db_path: str,
    domain: str,
    combined_bullets: list[str],
    ai_audit: DomainAuditResult | None,
) -> None:
    conn = connect_db(db_path)
    try:
        _ensure_audits_table(conn)
        highest_sev = _derive_highest_severity(ai_audit, combined_bullets)
        schema_drift_score = int(getattr(ai_audit, "schema_drift_score", 0) or 0) if ai_audit else 0
        schema_hash = str(getattr(ai_audit, "schema_hash", "") or "") if ai_audit else ""
        auth_flags = list(getattr(ai_audit, "auth_scoping_flags", None) or []) if ai_audit else []
        sandbox_flags = list(getattr(ai_audit, "sandbox_exposure_flags", None) or []) if ai_audit else []
        mcp_summary = (
            ai_audit.mcp_posture_summary()
            if ai_audit and hasattr(ai_audit, "mcp_posture_summary")
            else {
                "schema_drift_score": schema_drift_score,
                "schema_hash": schema_hash,
                "auth_scoping_flags": auth_flags,
                "sandbox_exposure_flags": sandbox_flags,
            }
        )
        raw_blob = (
            ai_audit.to_json()
            if ai_audit and hasattr(ai_audit, "to_json")
            else json.dumps({"domain": domain, "combined_bullets": combined_bullets})
        )
        conn.execute(
            """
            INSERT INTO ai_posture_audits (
                domain,
                scanned_at,
                finding_count,
                highest_severity,
                outreach_bullets_json,
                raw_result_json,
                schema_drift_score,
                schema_hash,
                auth_scoping_flags,
                sandbox_exposure_flags,
                mcp_findings_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(domain) DO UPDATE SET
                scanned_at = excluded.scanned_at,
                finding_count = excluded.finding_count,
                highest_severity = excluded.highest_severity,
                outreach_bullets_json = excluded.outreach_bullets_json,
                raw_result_json = excluded.raw_result_json,
                schema_drift_score = excluded.schema_drift_score,
                schema_hash = excluded.schema_hash,
                auth_scoping_flags = excluded.auth_scoping_flags,
                sandbox_exposure_flags = excluded.sandbox_exposure_flags,
                mcp_findings_json = excluded.mcp_findings_json
            """,
            (
                domain,
                datetime.now(timezone.utc).isoformat(),
                len(combined_bullets),
                highest_sev,
                json.dumps(combined_bullets),
                raw_blob,
                schema_drift_score,
                schema_hash,
                json.dumps(auth_flags),
                json.dumps(sandbox_flags),
                json.dumps(mcp_summary),
            ),
        )
        conn.commit()
    finally:
        conn.close()


async def run_batch(
    db_path: str = "leads.db",
    explicit_domains: list[str] | None = None,
    limit: int = 25,
    force_rescan: bool = False,
) -> list[dict[str, Any]]:
    if explicit_domains:
        normalized = [normalize_domain(d) for d in explicit_domains if normalize_domain(d)]
        db_lookup = _lookup_leads_by_domains(db_path, normalized)
        leads = [
            db_lookup.get(
                dom,
                {
                    "domain": dom,
                    "first_name": "there",
                    "company": dom,
                    "email": "",
                    "status": "",
                },
            )
            for dom in normalized
        ]
    else:
        leads = load_pending_domains(db_path=db_path, limit=limit, force_rescan=force_rescan)

    if not leads:
        return []

    domains = [item["domain"] for item in leads]
    scanner = AsyncMcpAiScanner(concurrency=15, timeout=7.0, check_subdomains=True, db_path=db_path)
    ai_results = await scanner.scan_domains(domains)
    save_results_to_sqlite(db_path, ai_results)
    by_domain = {r.domain: r for r in ai_results}

    async with httpx.AsyncClient(timeout=7.0, verify=True) as client:
        perim_tasks = [check_perimeter_posture(d, client) for d in domains]
        perim_results = await asyncio.gather(*perim_tasks)

    perim_by_domain = dict(zip(domains, perim_results))
    ready_payloads: list[dict[str, Any]] = []

    for item in leads:
        dom = item["domain"].lower()
        ai_audit = by_domain.get(dom)
        ai_bullets = ai_audit.outreach_bullets(limit=3) if ai_audit else []
        perim_bullets = perim_by_domain.get(dom, [])
        combined = list(dict.fromkeys(ai_bullets + perim_bullets))

        _persist_combined_bullets(db_path, dom, combined, ai_audit)
        if combined:
            built = build_brevo_payload(item, audit=ai_audit, domain=dom, combined_bullets=combined)
            if built is not None:
                ready_payloads.append(built)

    return ready_payloads


if __name__ == "__main__":
    import sys

    force = "--rescan" in sys.argv[1:]
    args = [a for a in sys.argv[1:] if a != "--rescan"]
    payloads = asyncio.run(
        run_batch(
            explicit_domains=args if args else None,
            limit=25,
            force_rescan=force,
        )
    )
    print(json.dumps({"flagged_outreach_count": len(payloads), "sample_payloads": payloads[:3]}, indent=2))
