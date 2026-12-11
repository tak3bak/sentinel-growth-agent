#!/usr/bin/env python3
"""Generate a client-ready HTML 72-Hour Exposure & AI Posture Teardown report."""

from __future__ import annotations

import argparse
import html
import json
import re
import sqlite3
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "server",
)


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {r[1] for r in rows}


def _safe_json_loads(raw: Any) -> Any:
    if not raw:
        return None
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        try:
            return json.loads(s)
        except json.JSONDecodeError:
            return None
    return None


def _doh_txt(qname: str) -> list[str]:
    url = f"https://cloudflare-dns.com/dns-query?name={qname}&type=TXT"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return [str(a.get("data", "")).strip('"') for a in data.get("Answer", []) if a.get("type") == 16]
    except Exception as exc:
        return [f"lookup-error: {exc}"]


def _http_headers(domain: str) -> dict[str, str]:
    url = f"https://{domain}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "NomadikSecurityPostureCheck/1.0"},
        method="HEAD",
    )
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            found = {"status": str(resp.status)}
            for k, v in resp.headers.items():
                lk = k.lower()
                if lk in SECURITY_HEADERS:
                    found[lk] = v
            return found
    except Exception as exc:
        return {"error": str(exc)}


def fetch_live_probe(domain: str) -> dict[str, Any]:
    clean = domain.strip().lower()
    apex_txts = _doh_txt(clean)
    dmarc_txts = _doh_txt(f"_dmarc.{clean}")
    spf_live = next((t for t in apex_txts if t.lower().startswith("v=spf1")), None)
    dmarc_live = next((t for t in dmarc_txts if "v=dmarc1" in t.lower()), None)
    return {
        "spf_live": spf_live,
        "dmarc_live": dmarc_live,
        "headers": _http_headers(clean),
    }


def _normalize_findings(
    lead_row: dict[str, Any],
    audit_row: dict[str, Any] | None,
    live: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    parsed_items: list[dict[str, str]] = []

    sources = [
        _safe_json_loads(lead_row.get("findings_json")),
        _safe_json_loads(audit_row.get("findings_json") if audit_row else None),
        _safe_json_loads(audit_row.get("findings") if audit_row else None),
        _safe_json_loads(lead_row.get("findings")),
    ]

    for src in sources:
        if isinstance(src, list):
            for idx, item in enumerate(src, start=1):
                if isinstance(item, dict):
                    title = str(item.get("title") or item.get("check") or item.get("id") or f"Finding #{idx}")
                    sev = str(item.get("severity") or "MEDIUM").upper()
                    detail = str(item.get("detail") or item.get("description") or item.get("summary") or json.dumps(item))
                    fix = str(item.get("remediation") or item.get("fix") or "Review endpoint/DNS configuration and enforce strict posture.")
                    parsed_items.append({"title": title, "severity": sev, "detail": detail, "fix": fix})
                elif isinstance(item, str) and item.strip():
                    parsed_items.append({
                        "title": f"Finding #{idx}",
                        "severity": "MEDIUM",
                        "detail": item.strip(),
                        "fix": "Verify DNS, TLS/header, and MCP/API authentication controls on affected endpoint.",
                    })
            if parsed_items:
                break
        elif isinstance(src, dict):
            for k, v in src.items():
                parsed_items.append({
                    "title": str(k),
                    "severity": "MEDIUM",
                    "detail": json.dumps(v) if isinstance(v, (dict, list)) else str(v),
                    "fix": "Validate configuration and apply least-privilege / strict transport policy.",
                })
            if parsed_items:
                break

    if not parsed_items:
        for field in ("findings", "recon_summary", "ai_hook"):
            text_val = (audit_row.get(field) if audit_row and audit_row.get(field) else None) or lead_row.get(field)
            if isinstance(text_val, str) and text_val.strip():
                lines = [line.strip(" -*\t") for line in text_val.splitlines() if line.strip(" -*\t")]
                for idx, line in enumerate(lines, start=1):
                    sev = "HIGH" if re.search(r"\b(high|critical|unauth|missing|exposed|none)\b", line, re.I) else "MEDIUM"
                    parsed_items.append({
                        "title": f"Observed Posture Signal #{idx}",
                        "severity": sev,
                        "detail": line,
                        "fix": "Enforce strict DNS DMARC/SPF alignment, security headers, and authenticated MCP/API access.",
                    })
                if parsed_items:
                    break

    if live:
        hdrs = live.get("headers") or {}
        if "error" not in hdrs:
            missing = [h for h in ("strict-transport-security", "content-security-policy", "x-content-type-options", "referrer-policy") if h not in hdrs]
            if missing:
                parsed_items.append({
                    "title": "Missing HTTP Security Headers on Web Edge",
                    "severity": "HIGH" if "strict-transport-security" in missing else "MEDIUM",
                    "detail": f"Live HEAD response missing: {', '.join(missing)}.",
                    "fix": "Configure HSTS (max-age=31536000; includeSubDomains), X-Content-Type-Options: nosniff, Referrer-Policy, and Content-Security-Policy on edge/reverse proxy.",
                })
        if not live.get("dmarc_live"):
            parsed_items.append({
                "title": "Missing DMARC Policy Record",
                "severity": "HIGH",
                "detail": "No v=DMARC1 TXT record returned for _dmarc.<domain>.",
                "fix": "Publish a _dmarc TXT record (start with p=quarantine or p=reject once DKIM/SPF alignment is confirmed).",
            })

    if not parsed_items:
        parsed_items.append({
            "title": "Perimeter & Email Authentication Baseline",
            "severity": "MEDIUM",
            "detail": f"Baseline posture recorded for {lead_row.get('domain', 'target domain')} in leads.db.",
            "fix": "Confirm DMARC enforcement (p=reject), SPF lookup count (<10), HSTS/CSP headers, and authenticated MCP/API routes.",
        })

    return parsed_items


def load_domain_data(db_path: Path, domain: str) -> tuple[dict[str, Any], dict[str, Any] | None]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        lead_cur = conn.execute(
            "SELECT * FROM leads WHERE LOWER(TRIM(domain)) = LOWER(TRIM(?)) LIMIT 1",
            (domain.strip(),),
        ).fetchone()
        if not lead_cur:
            raise ValueError(f"Domain not found in leads table: {domain}")
        lead_dict = dict(lead_cur)

        audit_dict: dict[str, Any] | None = None
        if _table_columns(conn, "ai_posture_audits"):
            audit_cur = conn.execute(
                "SELECT * FROM ai_posture_audits WHERE LOWER(TRIM(domain)) = LOWER(TRIM(?)) ORDER BY rowid DESC LIMIT 1",
                (domain.strip(),),
            ).fetchone()
            if audit_cur:
                audit_dict = dict(audit_cur)

        return lead_dict, audit_dict
    finally:
        conn.close()


def build_html_report(
    lead: dict[str, Any],
    audit: dict[str, Any] | None,
    findings: list[dict[str, str]],
    live: dict[str, Any] | None = None,
) -> str:
    e = html.escape
    domain = str(lead.get("domain") or "").strip()
    company = str(lead.get("company_name") or domain).strip()
    contact_email = str(lead.get("contact_email") or lead.get("email") or "N/A").strip()
    tier = str(lead.get("recommended_tier") or "CORE").strip()
    score = str(lead.get("lead_score") if lead.get("lead_score") is not None else "N/A")
    spf = str((live.get("spf_live") if live else None) or lead.get("spf_record") or "Not recorded").strip()
    dmarc = str((live.get("dmarc_live") if live else None) or lead.get("dmarc_record") or "Not recorded").strip()
    notes = str(lead.get("outreach_notes") or "").strip()
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    highest_sev = "MEDIUM"
    for item in findings:
        if item["severity"].upper() in ("HIGH", "CRITICAL"):
            highest_sev = item["severity"].upper()
            break
    if audit and audit.get("highest_severity"):
        highest_sev = str(audit["highest_severity"]).upper()

    finding_count = len(findings)
    finding_cards_html = []
    for i, item in enumerate(findings, start=1):
        sev_clean = item["severity"].upper()
        sev_class = "sev-high" if sev_clean in ("HIGH", "CRITICAL") else "sev-med"
        finding_cards_html.append(
            f"""
            <article class="finding-card">
              <div class="finding-head">
                <h3>Finding {i}: {e(item['title'])}</h3>
                <span class="pill {sev_class}">{e(sev_clean)}</span>
              </div>
              <p><strong>Observation:</strong> {e(item['detail'])}</p>
              <p><strong>Recommended Action:</strong> {e(item['fix'])}</p>
            </article>
            """
        )

    live_rows = ""
    if live and isinstance(live.get("headers"), dict):
        hdr_text = "\n".join(f"{k}: {v}" for k, v in live["headers"].items())
        live_rows = f"""
        <tr>
          <td><strong>Live HTTP / Edge Headers</strong></td>
          <td><pre style="margin:0">{e(hdr_text)}</pre></td>
        </tr>
        """

    notes_block = (
        f"<div class='meta-box'><strong>Outreach &amp; Telemetry Notes:</strong><pre>{e(notes)}</pre></div>"
        if notes
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>72-Hour Exposure &amp; AI Posture Teardown — {e(company)} ({e(domain)})</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Crect width='100' height='100' fill='%23121417'/%3E%3Cpath d='M50 14V86M50 38L26 14M50 38L74 14M50 38L72 56L50 74M50 64L74 86' stroke='%23FFFFFF' stroke-width='7' stroke-linecap='square' stroke-linejoin='miter' fill='none'/%3E%3C/svg%3E" />
  <style>
    :root {{
      --bg: #121417;
      --panel: #1B1F26;
      --panel-2: #16191F;
      --text: #F5F0E6;
      --muted: #8E96A4;
      --accent: #C8A96E;
      --ok: #4ADE80;
      --border: #2A303C;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.55;
    }}
    .container {{
      max-width: 980px;
      margin: 0 auto;
      padding: 32px 20px 64px;
    }}
    .header {{
      border-bottom: 1px solid var(--border);
      padding-bottom: 20px;
      margin-bottom: 28px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 16px;
    }}
    .org {{ color: var(--accent); font-weight: 700; font-size: 0.85rem; letter-spacing: 0.06em; text-transform: uppercase; }}
    h1 {{ margin: 6px 0; font-size: 1.85rem; }}
    .sub {{ color: var(--muted); font-size: 0.95rem; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 14px;
      margin-bottom: 28px;
    }}
    .kpi {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }}
    .kpi .label {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi .val {{ font-size: 1.35rem; font-weight: 700; margin-top: 4px; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin: 16px 0 28px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow: hidden;
    }}
    th, td {{
      text-align: left;
      padding: 12px 14px;
      border-bottom: 1px solid var(--border);
      font-size: 0.9rem;
      vertical-align: top;
    }}
    th {{ background: var(--panel-2); color: var(--muted); font-size: 0.8rem; text-transform: uppercase; }}
    code, pre {{
      font-family: var(--mono);
      font-size: 0.84rem;
    }}
    pre {{
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-word;
    }}
    .finding-card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 18px;
      margin-bottom: 14px;
    }}
    .finding-head {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 8px;
    }}
    .finding-head h3 {{ margin: 0; font-size: 1.05rem; }}
    .pill {{
      font-size: 0.75rem;
      font-weight: 700;
      padding: 3px 9px;
      border-radius: 999px;
      text-transform: uppercase;
    }}
    .sev-high {{ background: rgba(239, 68, 68, 0.18); color: #fca5a5; }}
    .sev-med {{ background: rgba(245, 158, 11, 0.18); color: #fcd34d; }}
    .meta-box {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
      margin-top: 20px;
    }}
    .credit-banner {{
      background: var(--panel-2);
      border-left: 4px solid var(--ok);
      border-radius: 8px;
      padding: 16px 18px;
      margin-top: 28px;
    }}
    @media print {{
      body {{ background: #ffffff; color: #111827; }}
      .kpi, table, .finding-card, .meta-box, .credit-banner, pre {{
        background: #ffffff;
        color: #111827;
        border-color: #d1d5db;
      }}
      th {{ background: #f3f4f6; color: #111827; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <div class="org">Nomadik Security Operations • 72-Hour Teardown ($299)</div>
        <h1>External Exposure &amp; AI Posture Teardown</h1>
        <div class="sub">Target: <strong>{e(company)}</strong> (<code>{e(domain)}</code>) • Contact: <code>{e(contact_email)}</code></div>
      </div>
      <div class="sub">
        <div>Generated: <code>{e(generated_at)}</code></div>
        <div>Architect: Kalen Vandenbos (<code>outreach@nomadik.site</code>)</div>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="label">Highest Severity</div>
        <div class="val">{e(highest_sev)}</div>
      </div>
      <div class="kpi">
        <div class="label">Confirmed Findings</div>
        <div class="val">{finding_count}</div>
      </div>
      <div class="kpi">
        <div class="label">Recommended Tier</div>
        <div class="val">{e(tier)}</div>
      </div>
      <div class="kpi">
        <div class="label">Lead Score</div>
        <div class="val">{e(score)}</div>
      </div>
    </div>

    <h2>DNS, Mail &amp; Edge Posture Snapshot</h2>
    <table>
      <thead>
        <tr>
          <th>Control</th>
          <th>Observed Value</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>SPF Record</strong></td>
          <td><code>{e(spf)}</code></td>
        </tr>
        <tr>
          <td><strong>DMARC Record</strong></td>
          <td><code>{e(dmarc)}</code></td>
        </tr>
        {live_rows}
      </tbody>
    </table>

    <h2>Findings &amp; Remediation Guidance</h2>
    {''.join(finding_cards_html)}

    {notes_block}

    <div class="credit-banner">
      <strong>$299 Teardown Credit Policy:</strong> 100% of your $299 teardown fee credits toward <strong>Sentinel Core</strong> ($99/mo, cancel anytime) or the <strong>4-Hour Emergency Lockdown</strong> ($1,499 one-time, includes 30 days of Sentinel Core) within 30 days. Portal: <code>https://nomadik.site/deliverables/</code>
    </div>
  </div>
</body>
</html>
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate HTML teardown report from leads.db and ai_posture_audits.")
    parser.add_argument("domain", help="Target domain in leads.db")
    parser.add_argument("--db", default="leads.db", help="Path to SQLite database (default: leads.db)")
    parser.add_argument("--out", default="", help="Output HTML file path (default: reports/<domain>-teardown.html)")
    parser.add_argument("--live", action="store_true", help="Fetch live Cloudflare DoH TXT records and HTTPS security headers")
    args = parser.parse_args()

    db_path = Path(args.db)
    if not db_path.exists():
        raise SystemExit(f"Database not found: {db_path}")

    lead, audit = load_domain_data(db_path, args.domain)
    live = fetch_live_probe(args.domain) if args.live else None
    findings = _normalize_findings(lead, audit, live=live)
    html_output = build_html_report(lead, audit, findings, live=live)

    clean_domain = re.sub(r"[^a-zA-Z0-9.-]", "_", args.domain.strip().lower())
    out_path = Path(args.out) if args.out else Path("reports") / f"{clean_domain}-teardown.html"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_output, encoding="utf-8")
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
