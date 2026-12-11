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
    linked = re.sub(
        r"(https?://[^\s<]+)",
        r'<a href="\1" style="color:#C8A96E;text-decoration:underline;word-break:break-all;">\1</a>',
        escaped,
    )
    paras = [
        f'<p style="margin:0 0 14px 0;color:#F5F0E6;font-size:14px;line-height:1.6;">{b.strip().replace(chr(10), "<br>")}</p>'
        for b in linked.split("\n\n")
        if b.strip()
    ]
    body_html = "".join(paras)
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
        '<a href="https://nomadik.site/audit/" style="color:#C8A96E;text-decoration:none;">LIVE AUDIT &rarr;</a>'
        '</td>'
        '</tr></table>'
        '</td></tr>'
        f'<tr><td style="padding:24px 24px 12px 24px;">{body_html}</td></tr>'
        '<tr><td style="padding:14px 24px;background-color:#16191F;border-top:1px solid #2A303C;'
        'font-family:monospace;font-size:11px;color:#8E96A4;">'
        'NOMADIK SECURITY OPERATIONS &bull; <a href="https://nomadik.site" style="color:#C8A96E;text-decoration:none;">nomadik.site</a>'
        '</td></tr>'
        '</table></td></tr></table></body></html>'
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
