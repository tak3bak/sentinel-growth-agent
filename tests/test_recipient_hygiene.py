"""Unit tests for recipient_hygiene email filtering."""

from __future__ import annotations

import pytest

from recipient_hygiene import check_recipient_email


@pytest.mark.parametrize(
    "email,expected_prefix",
    [
        ("", "missing_or_malformed"),
        (None, "missing_or_malformed"),
        ("bad-email", "missing_or_malformed"),
        ("a b@example.com", "missing_or_malformed"),
        ("responsible.disclosure@vercel.com", "blocked_role_prefix:"),
        ("disclosure@openai.com", "blocked_role_prefix:"),
        ("privacy@hellosalted.com", "blocked_role_prefix:"),
        ("dpo+eu@tetrate.io", "blocked_role_prefix:"),
        ("careers@texastitle.com", "blocked_role_prefix:"),
        ("legal@broomfieldhvac.com", "blocked_role_prefix:"),
        ("firstname.lastname@viaquestinc.com", "blocked_role_prefix:"),
        ("55317612-590-1471mhoffer@tcvs-mn.com", "phone_prefixed_local_part"),
        ("+1-303-555-0199info@example.com", "phone_prefixed_local_part"),
    ],
)
def test_bad_recipients_are_quarantined(email, expected_prefix: str) -> None:
    reason = check_recipient_email(email)
    assert reason is not None
    assert reason.startswith(expected_prefix)


@pytest.mark.parametrize(
    "email",
    [
        "eric@cckcpa.com",
        "franchise@1tomplumber.com",
        "a.bradshaw@embarkwithus.com",
        "info@k3techs.com",
        "support@mastra.ai",
        "founder@acme-2026.io",
    ],
)
def test_valid_recipients_pass(email: str) -> None:
    assert check_recipient_email(email) is None
