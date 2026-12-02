from __future__ import annotations

import html as html_lib
import re
import socket
from urllib.request import Request, urlopen

from .scraper_constants import (
    DISCOVERY_KEYWORDS,
    DOMAIN_RE,
    EMAIL_RE,
    EXCLUDED_DOMAINS,
    EXCLUDED_EMAIL_PREFIXES,
    GENERIC_TITLES,
    NON_PROD_LABELS,
    PREFERRED_PREFIXES,
    VERIFY_DNS,
)


def normalize_domain(raw: str) -> str:
    val = (raw or "").strip().lower()
    if not val or "*" in val:
        return ""
    val = re.sub(r"^https?://", "", val)
    val = val.split("/", 1)[0].split(":", 1)[0].strip(".")
    if val.startswith("www.") and len(val) > 4:
        val = val[4:]
    if not DOMAIN_RE.match(val):
        return ""
    if val in EXCLUDED_DOMAINS:
        return ""
    labels = val.split(".")
    if len(labels) != 2:
        return ""
    if labels[0] in DISCOVERY_KEYWORDS:
        return ""
    if any(lbl in NON_PROD_LABELS for lbl in labels):
        return ""
    return val


def is_dns_live(domain: str, timeout: float = 2.0) -> bool:
    if not VERIFY_DNS:
        return True
    prev_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        socket.getaddrinfo(domain, None)
        return True
    except Exception:
        return False
    finally:
        socket.setdefaulttimeout(prev_timeout)


def _clean_company_name(raw_name: str, domain: str) -> str:
    cleaned = re.sub(r"\s+", " ", html_lib.unescape(raw_name or "")).strip()
    cleaned = re.sub(r"\s+\b(?:lic|license|roc|ccb)\.?\s*#?\s*[a-z0-9-]+\s*$", "", cleaned, flags=re.I).strip()
    cleaned = cleaned.strip("|-–—:• ")
    lowered = cleaned.lower()
    if (
        not cleaned
        or len(cleaned) < 3
        or lowered in GENERIC_TITLES
        or lowered.startswith(("welcome to ", "home -", "home |", "just another "))
    ):
        return domain.split(".")[0].replace("-", " ").title()
    return cleaned[:80]


def enrich_domain_metadata(domain: str, timeout: float = 4.5) -> tuple[str, str]:
    """Fetch homepage and common contact/legal pages to extract (company_name, verified_on_site_email)."""
    found_emails: set[str] = set()
    raw_company_name = ""
    email_pattern = re.compile(r"[a-zA-Z0-9._%+-]+@" + re.escape(domain), re.I)

    probe_paths = (
        "",
        "/contact",
        "/contact-us",
        "/about",
        "/team",
        "/security",
        "/docs",
        "/.well-known/security.txt",
        "/privacy",
    )
    for path in probe_paths:
        url = f"https://{domain}{path}"
        try:
            req = Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; NomadikAudit/1.0)"})
            with urlopen(req, timeout=timeout) as resp:
                raw_html = resp.read(200_000).decode("utf-8", errors="ignore")
        except Exception:
            continue

        decoded_html = html_lib.unescape(raw_html)

        if not raw_company_name:
            og_match = re.search(
                r'<meta[^>]+property=["\']og:site_name["\'][^>]+content=["\']([^"\']+)["\']',
                decoded_html,
                re.I,
            )
            if og_match:
                candidate_name = og_match.group(1).strip()
                if candidate_name.lower() not in GENERIC_TITLES:
                    raw_company_name = candidate_name

        if not raw_company_name:
            title_match = re.search(r"<title[^>]*>(.*?)</title>", decoded_html, re.I | re.S)
            if title_match:
                raw_title = re.sub(r"\s+", " ", title_match.group(1)).strip()
                parts = [p.strip() for p in re.split(r"\s*[|\-–—:]\s*", raw_title) if p.strip()]
                for part in parts:
                    if part.lower() not in GENERIC_TITLES and not part.lower().startswith("welcome to "):
                        raw_company_name = part
                        break
                if not raw_company_name and parts:
                    raw_company_name = parts[0]

        for match in email_pattern.findall(decoded_html):
            cleaned = match.lower().strip(".")
            if (
                EMAIL_RE.match(cleaned)
                and not cleaned.startswith(EXCLUDED_EMAIL_PREFIXES)
                and not cleaned.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp"))
            ):
                found_emails.add(cleaned)

        if found_emails and raw_company_name and raw_company_name.lower() not in GENERIC_TITLES:
            break

    chosen_email = ""
    if found_emails:
        for prefix in PREFERRED_PREFIXES:
            for candidate in sorted(found_emails):
                if candidate.startswith(prefix):
                    chosen_email = candidate
                    break
            if chosen_email:
                break
        if not chosen_email:
            chosen_email = sorted(found_emails)[0]

    company_name = _clean_company_name(raw_company_name, domain)
    return company_name, chosen_email
