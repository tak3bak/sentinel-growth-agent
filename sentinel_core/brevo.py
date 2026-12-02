import html as html_lib
import json
import os
import re
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from .config import DB_PATH, load_env
from .db import connect_db


def render_clean_html(text_body: str) -> str:
    escaped = html_lib.escape(text_body)
    linked = re.sub(r"(https?://[^\s<]+)", r'<a href="\1">\1</a>', escaped)
    paras = [f"<p>{b.strip().replace(chr(10), '<br>')}</p>" for b in linked.split("\n\n") if b.strip()]
    return (
        '<html><body style="font-family:sans-serif;font-size:14px;line-height:1.5;color:#111;">'
        + "".join(paras)
        + "</body></html>"
    )


def check_daily_quota(
    db_path: Path | str = DB_PATH,
    daily_cap: int = 280,
    cold_only: bool = False,
) -> Tuple[int, bool]:
    conn = connect_db(db_path)
    if cold_only:
        used = conn.execute(
            "SELECT COUNT(*) FROM leads WHERE dispatched_at >= datetime('now', '-24 hours') "
            "AND status IN ('DISPATCHED', 'DISPATCHED_ACTIVE', 'FOLLOWUP_SENT', 'COMPLETED', 'REPLIED');"
        ).fetchone()[0]
    else:
        used = conn.execute(
            "SELECT COUNT(*) FROM leads WHERE COALESCE(last_contacted_at, dispatched_at) >= datetime('now', '-24 hours') "
            "AND status IN ('DISPATCHED', 'DISPATCHED_ACTIVE', 'FOLLOWUP_SENT', 'COMPLETED');"
        ).fetchone()[0]
    conn.close()
    return used, used < daily_cap


def send_brevo_email(
    to_email: str,
    subject: str,
    text_body: str,
    *,
    sender_name: Optional[str] = None,
    sender_email: Optional[str] = None,
    reply_to_email: Optional[str] = None,
    include_html: bool = True,
    tags: Optional[List[str]] = None,
    api_key: Optional[str] = None,
) -> str:
    load_env()
    key = (api_key or os.getenv("BREVO_API_KEY", "")).strip()
    if not key:
        raise RuntimeError("BREVO_API_KEY missing")

    s_name = sender_name or os.getenv("SENDER_NAME", "Kalen Vandenbos")
    s_email = sender_email or os.getenv("SENDER_EMAIL", "outreach@nomadik.site")

    payload: Dict[str, Any] = {
        "sender": {"name": s_name, "email": s_email},
        "to": [{"email": to_email}],
        "subject": subject,
        "textContent": text_body,
    }
    if reply_to_email:
        payload["replyTo"] = {"name": s_name, "email": reply_to_email}
    if include_html:
        payload["htmlContent"] = render_clean_html(text_body)
    if tags:
        payload["tags"] = tags

    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "accept": "application/json",
            "content-type": "application/json",
            "api-key": key,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        if resp.status not in (200, 201, 202):
            raise RuntimeError(f"Brevo HTTP {resp.status}")
        raw = resp.read().decode("utf-8")
        return json.loads(raw).get("messageId", "sent") if raw else "sent"


def fetch_brevo_events(event: str = "clicks", limit: int = 250, api_key: Optional[str] = None) -> List[Dict[str, Any]]:
    load_env()
    key = (api_key or os.getenv("BREVO_API_KEY", "")).strip()
    if not key:
        return []
    req = urllib.request.Request(
        f"https://api.brevo.com/v3/smtp/statistics/events?limit={limit}&event={event}",
        headers={"api-key": key, "accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8")).get("events", [])
