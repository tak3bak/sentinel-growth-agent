#!/usr/bin/env python3
"""Load and render Nomadik Security Operations email drafts from JSON."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

DEFAULT_DRAFTS_PATH = (
    Path.home()
    / "projects"
    / "nomadik-outreach-engine"
    / "drafts"
    / "smb_and_lockdown_emails.json"
)

EXPECTED_SEQUENCES = ("smb_sentinel", "emergency_lockdown_4hr")
EXPECTED_STAGES = ("initial", "followup_3_sentence", "breakup_3_sentence")


class EmailDraftError(Exception):
    """Raised when the email drafts JSON file is missing, malformed, or incomplete."""


def load_email_drafts(drafts_path: Path | str = DEFAULT_DRAFTS_PATH) -> dict[str, Any]:
    """Read and validate the email drafts JSON payload."""
    path = Path(drafts_path).expanduser()
    if not path.is_file():
        raise EmailDraftError(f"Drafts file not found: {path}")

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise EmailDraftError(f"Invalid JSON in {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise EmailDraftError("Top-level drafts JSON must be an object.")

    sequences = data.get("sequences")
    if not isinstance(sequences, dict):
        raise EmailDraftError("Missing or invalid 'sequences' object in drafts JSON.")

    for seq_name in EXPECTED_SEQUENCES:
        seq_obj = sequences.get(seq_name)
        if not isinstance(seq_obj, dict):
            raise EmailDraftError(f"Missing sequence '{seq_name}' in drafts JSON.")
        for stage_name in EXPECTED_STAGES:
            stage_obj = seq_obj.get(stage_name)
            if not isinstance(stage_obj, dict):
                raise EmailDraftError(
                    f"Missing stage '{stage_name}' in sequence '{seq_name}'."
                )
            subject = stage_obj.get("subject")
            body = stage_obj.get("body")
            if not isinstance(subject, str) or not subject.strip():
                raise EmailDraftError(
                    f"Missing non-empty 'subject' for {seq_name}.{stage_name}."
                )
            if not isinstance(body, str) or not body.strip():
                raise EmailDraftError(
                    f"Missing non-empty 'body' for {seq_name}.{stage_name}."
                )

    return data


def _render_template_text(
    template: str,
    first_name: str | None = None,
    company: str | None = None,
    domain: str | None = None,
) -> str:
    """Replace Brevo-style contact tokens cleanly with sensible fallbacks."""
    clean_first = (first_name or "").strip()
    clean_company = (company or "").strip()
    clean_domain = (domain or "").strip().lower()

    rendered = template
    if clean_first:
        rendered = rendered.replace("{{ contact.FIRSTNAME }}", clean_first)
    else:
        rendered = rendered.replace("Hi {{ contact.FIRSTNAME }},", "Hello,")
        rendered = rendered.replace("{{ contact.FIRSTNAME }}", "there")

    if clean_company:
        rendered = rendered.replace("{{ contact.COMPANY }}", clean_company)
    else:
        rendered = rendered.replace(" at {{ contact.COMPANY }}", "")
        rendered = rendered.replace("{{ contact.COMPANY }}", "your business")

    if clean_domain:
        rendered = rendered.replace("{{ contact.DOMAIN }}", clean_domain)
    else:
        rendered = rendered.replace("/?target={{ contact.DOMAIN }}&tier=core", "")
        rendered = rendered.replace("/?target={{ contact.DOMAIN }}&tier=emergency_1499", "")
        rendered = rendered.replace("?target={{ contact.DOMAIN }}&tier=core", "")
        rendered = rendered.replace("?target={{ contact.DOMAIN }}&tier=emergency_1499", "")
        rendered = rendered.replace("{{ contact.DOMAIN }}", "your domain")

    return rendered


def get_rendered_email(
    sequence: str,
    stage: str,
    first_name: str | None = None,
    company: str | None = None,
    domain: str | None = None,
    drafts_path: Path | str = DEFAULT_DRAFTS_PATH,
    data: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Return a dict with rendered 'subject' and 'body' for a sequence and stage."""
    payload = data if data is not None else load_email_drafts(drafts_path)
    sequences = payload["sequences"]

    if sequence not in sequences:
        available = ", ".join(sorted(sequences.keys()))
        raise EmailDraftError(
            f"Unknown sequence '{sequence}'. Available: {available}"
        )

    seq_stages = sequences[sequence]
    if stage not in seq_stages:
        available = ", ".join(sorted(seq_stages.keys()))
        raise EmailDraftError(
            f"Unknown stage '{stage}' in sequence '{sequence}'. Available: {available}"
        )

    raw_stage = seq_stages[stage]
    return {
        "sequence": sequence,
        "stage": stage,
        "subject": _render_template_text(
            raw_stage["subject"],
            first_name=first_name,
            company=company,
            domain=domain,
        ),
        "body": _render_template_text(
            raw_stage["body"],
            first_name=first_name,
            company=company,
            domain=domain,
        ),
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Load and preview Nomadik Security Operations email drafts."
    )
    parser.add_argument(
        "--file",
        default=str(DEFAULT_DRAFTS_PATH),
        help="Path to smb_and_lockdown_emails.json",
    )
    parser.add_argument(
        "--sequence",
        choices=list(EXPECTED_SEQUENCES),
        default="smb_sentinel",
        help="Email sequence to render",
    )
    parser.add_argument(
        "--stage",
        choices=list(EXPECTED_STAGES),
        default="initial",
        help="Sequence stage to render",
    )
    parser.add_argument(
        "--first-name",
        default="Alex",
        help="Sample contact first name for preview",
    )
    parser.add_argument(
        "--company",
        default="Summit Peak Logistics",
        help="Sample contact company for preview",
    )
    parser.add_argument(
        "--domain",
        default="summitpeaklogistics.com",
        help="Sample contact domain for preview",
    )
    parser.add_argument(
        "--list-all",
        action="store_true",
        help="Print all available sequence and stage combinations",
    )
    return parser


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    try:
        payload = load_email_drafts(args.file)
        if args.list_all:
            for seq_name, stages in payload["sequences"].items():
                for stage_name in stages:
                    print(f"{seq_name}.{stage_name}")
            return 0

        email = get_rendered_email(
            sequence=args.sequence,
            stage=args.stage,
            first_name=args.first_name,
            company=args.company,
            domain=args.domain,
            data=payload,
        )
    except EmailDraftError as exc:
        print(f"ERROR: {exc}")
        return 1

    print(f"Sequence : {email['sequence']}")
    print(f"Stage    : {email['stage']}")
    print(f"Subject  : {email['subject']}")
    print("-" * 60)
    print(email["body"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
