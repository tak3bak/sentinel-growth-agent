#!/usr/bin/env python3
"""Brevo outreach templates grounded in 2026 Shadow AI & incident data.

Strictly scoped to sentinel-growth-agent lead acquisition.
"""

from __future__ import annotations

import re

import argparse
import html
import json
import zlib
from dataclasses import dataclass
from typing import Dict, Tuple

SENDER_NAME = "Kalen Vandenbos | Nomadik Security Operations"
SENDER_EMAIL = "support@nomadik.site"
AUDIT_URL = "https://nomadik.site/audit"
SITE_URL = "https://nomadik.site"

TEMPLATE_KEYS: Tuple[str, ...] = (
    "shadow_ai_audit",
    "incident_cost_lockdown",
    "operationalize_sentinel",
)


@dataclass(frozen=True)
class LeadContext:
    first_name: str
    company: str
    domain: str
    finding: str = "exposed public attack surface and unmonitored endpoints"


TEMPLATE_SPECS: Dict[str, Dict[str, str]] = {
    "shadow_ai_audit": {
        "subject": "{company}: 34% of staff paste customer data into public AI",
        "body": (
            "Hi {first},\n\n"
            "PagerDuty's 2026 AI governance research found 66% of office "
            "staff use unapproved AI tools against company policy—and 34% "
            "have already pasted customer data into public LLMs (31% entered "
            "financial or internal strategy docs).\n\n"
            "Banning AI doesn't close the gap because 44% of employees route "
            "around slow, approved workflows. When I ran a passive check on "
            "{domain}, I also flagged {finding}.\n\n"
            "Nomadik Security Sentinel pairs external surface monitoring with "
            "governed detection across four tiers (Core through Enterprise) "
            "plus a 4-hour emergency lockdown if an exposure turns active.\n\n"
            "Want a quick baseline breakdown for {domain}? Start here or "
            "reply directly:\n{audit_url}\n\n"
            "Kalen Vandenbos\n"
            "Founder, Nomadik Security Operations\n"
            "{site_url} | {sender_email}"
        ),
    },
    "incident_cost_lockdown": {
        "subject": "Quick math on {domain} downtime vs. 4-hour lockdown",
        "body": (
            "Hi {first},\n\n"
            "According to PagerDuty's 2026 State of AI-First Operations "
            "report, 68% of organizations lose over $300K per hour during a "
            "major incident, and 52% cite brand damage as the worst lasting "
            "consequence.\n\n"
            "Most lean teams don't lose that money because they lack tools—"
            "they lose it spending ~85 minutes per incident stitching logs, "
            "runbooks, and alerts together by hand at 2 AM.\n\n"
            "We built Nomadik Security Sentinel to give {company} an "
            "automated L1 triage and defense layer without a 24/7 SOC:\n"
            "- Core & Pro: Signal mapping, alert deduplication, escalation\n"
            "- Active-Defense & Enterprise: Pre-validated containment with "
            "full audit trails\n"
            "- Immediate 4-Hour Emergency Lockdown: Rapid live containment\n\n"
            "If you want a zero-friction security audit on {domain}, grab a "
            "slot here:\n{audit_url}\n\n"
            "Kalen Vandenbos\n"
            "Founder, Nomadik Security Operations\n"
            "{site_url} | {sender_email}"
        ),
    },
    "operationalize_sentinel": {
        "subject": "Re: {company} external posture + AI attack surface",
        "body": (
            "Hi {first},\n\n"
            "Following up briefly—77% of organizations are raising AI spend "
            "this year, yet fewer than 10% scale autonomous workflows safely "
            "because AI misconfigurations and silent drift bypass static "
            "threshold alerts.\n\n"
            "If {company} is shipping AI features or dealing with shadow AI "
            "internally, we map your real signal paths in the first 30 days "
            "so engineering and security work from one picture.\n\n"
            "Details on tiers and audit scope: {audit_url}\n\n"
            "Worth a 10-minute review next week?\n\n"
            "Kalen Vandenbos\n"
            "Nomadik Security Operations | {sender_email}"
        ),
    },
}


def _clean(value: str, default: str) -> str:
    cleaned = (value or "").strip()
    return cleaned if cleaned else default


def _to_html(text: str) -> str:
    paragraphs = []
    for block in text.strip().split("\n\n"):
        escaped_lines = []
        for line in block.splitlines():
            esc = html.escape(line)
            esc = re.sub(
                r"(https?://[^\s<]+)",
                r'<a href="\1" style="color:#C8A96E;text-decoration:underline;word-break:break-all;">\1</a>',
                esc,
            )
            escaped_lines.append(esc)
        paragraphs.append(
            '<p style="margin:0 0 14px 0;color:#F5F0E6;font-size:14px;line-height:1.6;">'
            + "<br>".join(escaped_lines)
            + "</p>"
        )
    body_html = "\n".join(paragraphs)
    return (
        '<!DOCTYPE html><html><body style="margin:0;padding:0;background-color:#121417;color:#F5F0E6;'
        'font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,sans-serif;">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#121417;padding:24px 12px;">'
        '<tr><td align="center">'
        '<table role="presentation" width="600" cellpadding="0" cellspacing="0" '
        'style="max-width:600px;width:100%;background-color:#1B1F26;border:1px solid #2A303C;border-radius:10px;overflow:hidden;">'
        '<tr><td style="padding:18px 24px;background-color:#16191F;border-bottom:1px solid #2A303C;">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>'
        '<td width="38" valign="middle">'
        '<img src="https://nomadik.site/nomadik_logo_1200x1200.png" width="30" height="30" alt="Nomadik" '
        'style="display:block;border:1px solid #C8A96E;border-radius:4px;" />'
        '</td>'
        '<td valign="middle" style="padding-left:10px;">'
        '<div style="font-size:13px;font-weight:700;letter-spacing:0.08em;color:#F5F0E6;">NOMADIK</div>'
        '<div style="font-family:monospace;font-size:10px;letter-spacing:0.14em;color:#C8A96E;text-transform:uppercase;">SECURITY OPERATIONS // ᛉ × ᚱ</div>'
        '</td>'
        '<td align="right" valign="middle" style="font-family:monospace;font-size:11px;color:#8E96A4;">'
        '<a href="https://nomadik.site/#packages" style="color:#C8A96E;text-decoration:none;">PACKAGES &rarr;</a>'
        '</td>'
        '</tr></table>'
        '</td></tr>'
        f'<tr><td style="padding:24px 24px 12px 24px;">\n{body_html}\n</td></tr>'
        '<tr><td style="padding:14px 24px;background-color:#16191F;border-top:1px solid #2A303C;'
        'font-family:monospace;font-size:11px;color:#8E96A4;">'
        'NOMADIK SECURITY OPERATIONS &bull; Principal Architect: Kalen Vandenbos &bull; '
        '<a href="https://nomadik.site" style="color:#C8A96E;text-decoration:none;">nomadik.site</a>'
        '</td></tr>'
        '</table></td></tr></table></body></html>'
    )



def render_template(
    template_key: str, lead: LeadContext
) -> Dict[str, object]:
    """Return a Brevo /v3/smtp/email content payload (without recipient)."""
    if template_key not in TEMPLATE_SPECS:
        valid = ", ".join(sorted(TEMPLATE_SPECS))
        raise ValueError(
            f"Unknown template_key '{template_key}'. Choose from: {valid}"
        )

    ctx = {
        "first": _clean(lead.first_name, "there"),
        "company": _clean(lead.company, "your team"),
        "domain": _clean(lead.domain, "your domain"),
        "finding": _clean(
            lead.finding,
            "external exposure across public DNS, TLS, or endpoints",
        ),
        "audit_url": AUDIT_URL,
        "site_url": SITE_URL,
        "sender_email": SENDER_EMAIL,
    }
    selected = TEMPLATE_SPECS[template_key]
    body = selected["body"].format(**ctx)
    return {
        "sender": {"name": SENDER_NAME, "email": SENDER_EMAIL},
        "subject": selected["subject"].format(**ctx),
        "textContent": body,
        "htmlContent": _to_html(body),
        "tags": ["sentinel-growth-agent", template_key],
    }


def build_brevo_payload(
    template_key: str,
    to_email: str,
    lead: LeadContext,
    to_name: str = "",
) -> Dict[str, object]:
    """Build a complete Brevo /v3/smtp/email request body with recipient."""
    email = (to_email or "").strip()
    if "@" not in email:
        raise ValueError(f"Invalid recipient email: '{to_email}'")

    recipient: Dict[str, str] = {"email": email}
    clean_name = (to_name or lead.first_name or "").strip()
    if clean_name:
        recipient["name"] = clean_name

    payload = render_template(template_key, lead)
    payload["to"] = [recipient]
    payload["replyTo"] = {"name": SENDER_NAME, "email": SENDER_EMAIL}
    return payload


def compose_cold_outreach(
    domain: str,
    company: str,
    contact: str,
    recon: str,
    rec_tier: str,
    risk_category: str,
    checkout_url: str,
) -> Tuple[str, str, str]:
    """Build pipeline_orchestrator subject/body with PagerDuty-backed hooks.

    Preserves recon summary, risk_category, checkout_url, and opt-out notice.
    """
    clean_domain = _clean(domain, "your domain")
    clean_risk = _clean(risk_category, "Perimeter & AI Posture Gap")
    salutation = (
        f"Hi {contact.split()[0]},"
        if contact and contact.strip()
        else "Hello,"
    )
    tier_upper = (rec_tier or "").strip().upper()

    if tier_upper == "EMERGENCY_1499":
        template_key = "incident_cost_lockdown"
        subject_line = (
            f"Urgent ({clean_domain}): {clean_risk} — "
            "downtime math vs. 4-hr lockdown"
        )
        hook_line = (
            f"During a passive external posture check of {clean_domain}, our "
            f"sensors flagged an active exposure ({clean_risk}) leaving "
            "internal endpoints or credentials reachable. PagerDuty's 2026 "
            "operations report found 68% of organizations lose $300K+ per "
            "hour during major incidents—often burning ~85 minutes per event "
            "stitching logs and runbooks together manually."
        )
        cta_label = "4-Hour Rapid Remediation & Containment"
    else:
        bucket = zlib.crc32(clean_domain.lower().encode("utf-8")) % 2
        if bucket == 0:
            template_key = "shadow_ai_audit"
            subject_line = (
                f"{clean_domain}: {clean_risk} & shadow AI exposure detected"
            )
            hook_line = (
                f"During a passive DNS, perimeter, and AI/MCP posture check "
                f"of {clean_domain}, we detected configuration gaps "
                f"({clean_risk}) that expose {clean_domain} to spoofing or "
                "unauthenticated API/tool access. PagerDuty's 2026 governance "
                "study also found 66% of staff use unapproved AI tools and "
                "34% have pasted customer data into public LLMs—so external "
                "gaps compound internal leakage fast."
            )
        else:
            template_key = "operationalize_sentinel"
            subject_line = (
                f"{clean_domain}: {clean_risk} & AI attack surface gap"
            )
            hook_line = (
                f"During a passive DNS, perimeter, and AI/MCP posture check "
                f"of {clean_domain}, we detected configuration gaps "
                f"({clean_risk}) that expose {clean_domain} to spoofing or "
                "unauthenticated tool/API interaction. While 77% of companies "
                "are raising AI spend this year, fewer than 10% scale safely "
                "because misconfigurations bypass static threshold alerts."
            )
        cta_label = "Automated Perimeter & MCP Posture Fix Guide"

    body = (
        f"{salutation}\n\n"
        f"{hook_line}\n\n"
        f"Passive scan summary for {clean_domain}:\n{recon}\n\n"
        f"{cta_label}: {checkout_url}\n\n"
        f"If you would prefer not to receive security posture notices for "
        f"{clean_domain}, reply 'opt out' and we will remove your domain "
        "immediately.\n\n"
        "— Kalen Vandenbos\n"
        "Principal Security Architect | Nomadik Security Operations "
        "(nomadik.site)"
    )
    return template_key, subject_line, body


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Preview Brevo outreach payloads."
    )
    parser.add_argument(
        "--template", default="shadow_ai_audit", choices=list(TEMPLATE_KEYS)
    )
    parser.add_argument("--first-name", default="Alex")
    parser.add_argument("--company", default="Acme SaaS")
    parser.add_argument("--domain", default="acmesaas.io")
    parser.add_argument("--finding", default="missing DMARC enforcement")
    args = parser.parse_args()

    payload = render_template(
        args.template,
        LeadContext(
            first_name=args.first_name,
            company=args.company,
            domain=args.domain,
            finding=args.finding,
        ),
    )
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
