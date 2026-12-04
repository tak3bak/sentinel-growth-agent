#!/usr/bin/env python3
"""Resilient Brevo API sender for outreach_templates.py with retry/backoff."""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path
from typing import Any, Dict

import requests

from outreach_templates import LeadContext, TEMPLATE_KEYS, build_brevo_payload

try:
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parent / ".env")
except ImportError:
    pass

BREVO_SMTP_ENDPOINT = "https://api.brevo.com/v3/smtp/email"


def send_template_email(
    template_key: str,
    to_email: str,
    lead: LeadContext,
    to_name: str = "",
    dry_run: bool = True,
    max_retries: int = 3,
    timeout_s: float = 15.0,
) -> Dict[str, Any]:
    """Send a rendered outreach template via Brevo with transient retry."""
    payload = build_brevo_payload(
        template_key, to_email, lead, to_name=to_name
    )
    if dry_run:
        return {
            "status": "dry_run",
            "endpoint": BREVO_SMTP_ENDPOINT,
            "payload": payload,
        }

    api_key = os.getenv("BREVO_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("BREVO_API_KEY is not set in environment or .env")

    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "api-key": api_key,
    }
    last_error = ""
    for attempt in range(1, max_retries + 1):
        try:
            resp = requests.post(
                BREVO_SMTP_ENDPOINT,
                headers=headers,
                json=payload,
                timeout=timeout_s,
            )
            if 200 <= resp.status_code < 300:
                body = resp.json() if resp.content else {}
                return {
                    "status": "sent",
                    "http_status": resp.status_code,
                    "message_id": body.get("messageId"),
                    "attempt": attempt,
                }
            last_error = f"HTTP {resp.status_code}: {resp.text[:240]}"
            if resp.status_code < 500 and resp.status_code != 429:
                break
        except (requests.RequestException, ConnectionResetError, OSError) as e:
            last_error = f"{type(e).__name__}: {e}"

        if attempt < max_retries:
            time.sleep(2.0 ** (attempt - 1))

    raise RuntimeError(
        f"Brevo send failed after {max_retries} attempts: {last_error}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Send or dry-run a Brevo template."
    )
    parser.add_argument(
        "--template", required=True, choices=list(TEMPLATE_KEYS)
    )
    parser.add_argument("--to", required=True, help="Recipient email.")
    parser.add_argument("--first-name", default="")
    parser.add_argument("--company", default="")
    parser.add_argument("--domain", required=True)
    parser.add_argument("--finding", default="")
    parser.add_argument(
        "--send", action="store_true", help="Transmit via Brevo API."
    )
    args = parser.parse_args()

    lead = LeadContext(
        first_name=args.first_name,
        company=args.company,
        domain=args.domain,
        finding=args.finding,
    )
    result = send_template_email(
        template_key=args.template,
        to_email=args.to,
        lead=lead,
        dry_run=not args.send,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
