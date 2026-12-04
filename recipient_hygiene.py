#!/usr/bin/env python3
"""Recipient email hygiene filter for sentinel-growth-agent dispatch."""

from __future__ import annotations

import re
from typing import FrozenSet, Optional

BLOCKED_LOCAL_PARTS: FrozenSet[str] = frozenset(
    {
        "abuse",
        "bugbounty",
        "career",
        "careers",
        "compliance",
        "disclosure",
        "do-not-reply",
        "donotreply",
        "dpo",
        "first.last",
        "firstname.lastname",
        "gdpr",
        "hostmaster",
        "jobs",
        "legal",
        "mailer-daemon",
        "no-reply",
        "noreply",
        "postmaster",
        "privacy",
        "recruiting",
        "responsible.disclosure",
        "security-disclosure",
        "security.disclosure",
        "unsubscribe",
        "your.name",
        "yourname",
    }
)

# Matches 7+ digit/separator phone fragments fused onto the start of local-part
PHONE_PREFIX_RE = re.compile(r"^\+?\d[\d\-.()]{5,}\d")
LOCAL_VALID_RE = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$")
DOMAIN_VALID_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")


def check_recipient_email(email: Optional[str]) -> Optional[str]:
    """Return a short quarantine reason if email should not be dispatched.

    Returns None when the recipient address passes syntax and hygiene checks.
    """
    raw = (email or "").strip()
    if not raw or raw.count("@") != 1:
        return "missing_or_malformed"

    local_raw, domain_raw = raw.split("@", 1)
    local = local_raw.lower()
    domain = domain_raw.lower()

    if (
        not local
        or not domain
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
        or domain.startswith(".")
        or domain.endswith(".")
        or ".." in domain
        or not LOCAL_VALID_RE.match(local)
        or not DOMAIN_VALID_RE.match(domain)
    ):
        return "missing_or_malformed"

    if PHONE_PREFIX_RE.match(local):
        return "phone_prefixed_local_part"

    local_base = local.split("+", 1)[0]
    if local_base in BLOCKED_LOCAL_PARTS:
        return f"blocked_role_prefix:{local_base}"

    return None
