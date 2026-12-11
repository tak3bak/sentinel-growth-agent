#!/usr/bin/env python3
"""Dispatch rendered Nomadik Security Operations email drafts via Brevo v3 API."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ENGINE_DIR = Path.home() / "projects" / "nomadik-outreach-engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from load_email_drafts import (  # noqa: E402
    DEFAULT_DRAFTS_PATH,
    EmailDraftError,
    EXPECTED_SEQUENCES,
    EXPECTED_STAGES,
    get_rendered_email,
    load_email_drafts,
)

BREVO_SMTP_URL = "https://api.brevo.com/v3/smtp/email"
DEFAULT_SENDER_NAME = "Kalen Vandenbos"
DEFAULT_SENDER_EMAIL = "support@nomadik.site"


class BrevoDispatchError(Exception):
    """Raised when configuration is missing or Brevo rejects a request."""


def _load_dotenv_if_present() -> None:
    """Populate os.environ from ~/.env or ./.env without overwriting set vars."""
    for env_path in (Path.home() / ".env", ENGINE_DIR / ".env", Path.cwd() / ".env"):
        if not env_path.is_file():
            continue
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val


def build_brevo_payload(
    to_email: str,
    sequence: str,
    stage: str,
    first_name: str | None = None,
    company: str | None = None,
    domain: str | None = None,
    sender_name: str = DEFAULT_SENDER_NAME,
    sender_email: str = DEFAULT_SENDER_EMAIL,
    drafts_path: Path | str = DEFAULT_DRAFTS_PATH,
    drafts_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Render a sequence/stage draft and build the Brevo /v3/smtp/email payload."""
    clean_to = (to_email or "").strip()
    if not clean_to or "@" not in clean_to:
        raise BrevoDispatchError(f"Invalid recipient email: '{to_email}'")

    inferred_domain = (domain or "").strip().lower()
    if not inferred_domain and "@" in clean_to:
        inferred_domain = clean_to.split("@", 1)[1].strip().lower()

    rendered = get_rendered_email(
        sequence=sequence,
        stage=stage,
        first_name=first_name,
        company=company,
        domain=inferred_domain,
        drafts_path=drafts_path,
        data=drafts_data,
    )

    recipient: dict[str, str] = {"email": clean_to}
    if first_name and first_name.strip():
        recipient["name"] = first_name.strip()

    return {
        "sender": {
            "name": sender_name,
            "email": sender_email,
        },
        "to": [recipient],
        "replyTo": {
            "name": sender_name,
            "email": sender_email,
        },
        "subject": rendered["subject"],
        "textContent": rendered["body"],
    }


def send_draft_via_brevo(
    to_email: str,
    sequence: str,
    stage: str,
    first_name: str | None = None,
    company: str | None = None,
    domain: str | None = None,
    api_key: str | None = None,
    sender_name: str = DEFAULT_SENDER_NAME,
    sender_email: str = DEFAULT_SENDER_EMAIL,
    drafts_path: Path | str = DEFAULT_DRAFTS_PATH,
    drafts_data: dict[str, Any] | None = None,
    dry_run: bool = True,
    timeout: int = 20,
) -> dict[str, Any]:
    """Render a draft and either preview (dry_run=True) or POST to Brevo v3 API."""
    payload = build_brevo_payload(
        to_email=to_email,
        sequence=sequence,
        stage=stage,
        first_name=first_name,
        company=company,
        domain=domain,
        sender_name=sender_name,
        sender_email=sender_email,
        drafts_path=drafts_path,
        drafts_data=drafts_data,
    )

    if dry_run:
        return {
            "dry_run": True,
            "endpoint": BREVO_SMTP_URL,
            "payload": payload,
        }

    _load_dotenv_if_present()
    resolved_key = (api_key or os.environ.get("BREVO_API_KEY") or "").strip()
    if not resolved_key:
        raise BrevoDispatchError(
            "BREVO_API_KEY is not set in environment or .env."
        )

    body_bytes = json.dumps(payload).encode("utf-8")
    req = Request(
        BREVO_SMTP_URL,
        data=body_bytes,
        method="POST",
        headers={
            "accept": "application/json",
            "api-key": resolved_key,
            "content-type": "application/json",
        },
    )

    try:
        with urlopen(req, timeout=timeout) as resp:
            status_code = resp.getcode()
            raw_text = resp.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise BrevoDispatchError(
            f"Brevo API HTTP {exc.code}: {err_body}"
        ) from exc
    except URLError as exc:
        raise BrevoDispatchError(
            f"Network error calling Brevo API: {exc.reason}"
        ) from exc

    parsed_response: Any
    try:
        parsed_response = json.loads(raw_text) if raw_text else {}
    except json.JSONDecodeError:
        parsed_response = {"raw": raw_text}

    return {
        "dry_run": False,
        "status_code": status_code,
        "response": parsed_response,
        "payload": payload,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Dispatch Nomadik Security Operations email drafts via Brevo."
    )
    parser.add_argument("--to", required=True, help="Recipient email address")
    parser.add_argument("--first-name", default="", help="Contact first name")
    parser.add_argument("--company", default="", help="Contact company name")
    parser.add_argument("--domain", default="", help="Contact target domain")
    parser.add_argument(
        "--sequence",
        choices=list(EXPECTED_SEQUENCES),
        default="smb_sentinel",
        help="Sequence name in smb_and_lockdown_emails.json",
    )
    parser.add_argument(
        "--stage",
        choices=list(EXPECTED_STAGES),
        default="initial",
        help="Stage name within the selected sequence",
    )
    parser.add_argument(
        "--file",
        default=str(DEFAULT_DRAFTS_PATH),
        help="Path to smb_and_lockdown_emails.json",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Actually send via Brevo API (default is dry-run preview)",
    )
    return parser


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    try:
        drafts_data = load_email_drafts(args.file)
        result = send_draft_via_brevo(
            to_email=args.to,
            sequence=args.sequence,
            stage=args.stage,
            first_name=args.first_name or None,
            company=args.company or None,
            domain=args.domain or None,
            drafts_data=drafts_data,
            dry_run=not args.live,
        )
    except (EmailDraftError, BrevoDispatchError) as exc:
        print(f"ERROR: {exc}")
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
