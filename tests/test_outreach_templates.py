"""Unit tests for outreach_templates and brevo_template_sender."""

from __future__ import annotations

import pytest

from brevo_template_sender import send_template_email
from outreach_templates import (
    LeadContext,
    SENDER_EMAIL,
    TEMPLATE_KEYS,
    build_brevo_payload,
    compose_cold_outreach,
    render_template,
)


@pytest.mark.parametrize("template_key", TEMPLATE_KEYS)
def test_all_templates_render_with_required_fields(template_key: str) -> None:
    lead = LeadContext(
        first_name="Jordan",
        company="Northstar AI",
        domain="northstar.example",
        finding="open staging endpoint and missing DMARC",
    )
    payload = render_template(template_key, lead)
    subject = str(payload["subject"])

    assert payload["sender"]["email"] == SENDER_EMAIL
    assert "Northstar AI" in subject or "northstar.example" in subject
    assert "https://nomadik.site/audit" in str(payload["textContent"])
    assert "<p" in str(payload["htmlContent"])
    assert "#121417" in str(payload["htmlContent"])
    assert template_key in payload["tags"]


def test_html_escaping_prevents_raw_tags() -> None:
    lead = LeadContext(
        first_name="<script>alert(1)</script>",
        company="Acme & Co",
        domain="acme.example",
        finding="<b>exposed</b> header",
    )
    shadow_html = str(render_template("shadow_ai_audit", lead)["htmlContent"])
    cost_html = str(
        render_template("incident_cost_lockdown", lead)["htmlContent"]
    )

    assert "<script>" not in shadow_html
    assert "&lt;script&gt;" in shadow_html
    assert "&lt;b&gt;exposed&lt;/b&gt; header" in shadow_html
    assert "Acme &amp; Co" in cost_html


def test_build_brevo_payload_validates_recipient() -> None:
    lead = LeadContext(first_name="Sam", company="Vela", domain="vela.example")
    payload = build_brevo_payload(
        "incident_cost_lockdown", "sam@vela.example", lead
    )
    assert payload["to"] == [{"email": "sam@vela.example", "name": "Sam"}]
    assert payload["replyTo"]["email"] == SENDER_EMAIL

    with pytest.raises(ValueError):
        build_brevo_payload("incident_cost_lockdown", "not-an-email", lead)


def test_unknown_template_raises_value_error() -> None:
    lead = LeadContext(first_name="Sam", company="Vela", domain="vela.example")
    with pytest.raises(ValueError):
        render_template("nonexistent_template", lead)


def test_sender_dry_run_skips_network() -> None:
    lead = LeadContext(first_name="Sam", company="Vela", domain="vela.example")
    res = send_template_email(
        template_key="operationalize_sentinel",
        to_email="sam@vela.example",
        lead=lead,
        dry_run=True,
    )
    assert res["status"] == "dry_run"
    assert res["payload"]["to"][0]["email"] == "sam@vela.example"


def test_compose_cold_outreach_emergency_and_standard_tiers() -> None:
    tpl_em, subj_em, body_em = compose_cold_outreach(
        domain="alpha.example",
        company="Alpha",
        contact="Dana Smith",
        recon="Exposed /metrics and missing DMARC",
        rec_tier="EMERGENCY_1499",
        risk_category="Unauthenticated MCP RPC",
        checkout_url="https://nomadik.site/checkout?tier=emergency",
    )
    assert tpl_em == "incident_cost_lockdown"
    assert "4-hr lockdown" in subj_em
    assert "Hi Dana," in body_em
    assert "$300K+" in body_em
    assert "https://nomadik.site/checkout?tier=emergency" in body_em
    assert "reply 'opt out'" in body_em

    tpl_std, subj_std, body_std = compose_cold_outreach(
        domain="beta.example",
        company="Beta",
        contact="",
        recon="Missing HSTS",
        rec_tier="CORE",
        risk_category="Permissive CORS",
        checkout_url="https://nomadik.site/audit/?target=beta.example",
    )
    assert tpl_std in {"shadow_ai_audit", "operationalize_sentinel"}
    assert "Permissive CORS" in subj_std
    assert "Hello," in body_std
    assert "Missing HSTS" in body_std
    assert "https://nomadik.site/audit/?target=beta.example" in body_std
