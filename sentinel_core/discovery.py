from __future__ import annotations

import csv
import json
import logging
import os
import random
import re
import sys
import time
import urllib.parse
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote_plus
from urllib.request import Request, urlopen

from .db import connect_db
from .enrichment import normalize_domain
from .scraper_constants import (
    AUTO_DISCOVER,
    BLOCKLIST as DEFAULT_BLOCKLIST,
    DB_PATH,
    DISCOVERY_KEYWORDS,
    EMAIL_RE,
    MAX_NEW_LEADS,
    PROSPECTS_FILE,
    SEARCH_QUERIES,
    SKIP_SEARCH_QUERIES,
    TARGET_PROFILE,
)


def _active_blocklist():
    facade = sys.modules.get("auto_scraper")
    if facade is not None and hasattr(facade, "BLOCKLIST"):
        return facade.BLOCKLIST
    return DEFAULT_BLOCKLIST


def record_http_cooldown(url: str, status_code: int, retry_after_header: str | None = None) -> bool:
    """Place a domain or endpoint on temporary cooldown after rate-limit, WAF, or gateway errors."""
    if status_code not in (403, 429, 502, 503, 504):
        return False

    if status_code == 403:
        ttl = 900.0
    elif status_code in (502, 504):
        ttl = 120.0
    else:
        ttl = 300.0

    if retry_after_header:
        try:
            parsed_ttl = float(retry_after_header.strip())
            if parsed_ttl > 0:
                ttl = min(parsed_ttl, 3600.0)
        except ValueError:
            pass

    _active_blocklist().add_cooldown(
        url,
        ttl_seconds=ttl,
        reason=f"http_{status_code}",
        include_parent_domain=(status_code == 429),
    )
    logging.warning(f"HTTP {status_code} on {url}; cooldown set to {ttl:.0f}s")
    return True


def _get_existing_domains(db_path: Path) -> set[str]:
    if not db_path.exists():
        return set()
    try:
        conn = connect_db(db_path)
        rows = conn.execute("SELECT domain FROM leads WHERE domain IS NOT NULL").fetchall()
        conn.close()
        return {row[0].strip().lower() for row in rows if row and row[0]}
    except Exception:
        return set()


def _load_from_file(path: Path) -> list[tuple[str, str]]:
    records: list[tuple[str, str]] = []
    if not path.exists():
        return records

    try:
        if path.suffix.lower() == ".json":
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, str):
                        dom = normalize_domain(item)
                        if dom:
                            records.append((dom, ""))
                    elif isinstance(item, dict):
                        dom = normalize_domain(str(item.get("domain") or item.get("target") or ""))
                        email = str(item.get("email") or item.get("contact_email") or "").strip().lower()
                        if not EMAIL_RE.match(email):
                            email = ""
                        if dom:
                            records.append((dom, email))
        elif path.suffix.lower() == ".csv":
            with path.open("r", encoding="utf-8", newline="") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    dom = normalize_domain(str(row.get("domain") or row.get("target") or ""))
                    email = str(row.get("email") or row.get("contact_email") or "").strip().lower()
                    if not EMAIL_RE.match(email):
                        email = ""
                    if dom:
                        records.append((dom, email))
        else:
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = [p.strip() for p in line.split(",")]
                dom = normalize_domain(parts[0])
                email = parts[1].lower() if len(parts) > 1 and EMAIL_RE.match(parts[1].lower()) else ""
                if dom:
                    records.append((dom, email))
    except Exception as exc:
        logging.error(f"Failed parsing prospects file {path}: {exc}")

    return records


def _fetch_from_search(query: str, limit: int = 25) -> list[tuple[str, str]]:
    """Query DuckDuckGo Lite HTML (with Bing fallback) to discover real websites."""
    bl = _active_blocklist()
    url = "https://lite.duckduckgo.com/lite/"
    if bl.is_blocked(url):
        return []
    body = urllib.parse.urlencode({"q": query}).encode("utf-8")
    req = Request(
        url,
        data=body,
        headers={
            "User-Agent": "Mozilla/5.0 (Linux; Android 15; Pixel 10 Pro) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    try:
        with urlopen(req, timeout=12) as resp:
            page = resp.read().decode("utf-8", errors="ignore")
            for uddg in re.findall(r'uddg=([^&"\']+)', page, re.I):
                dom = normalize_domain(urllib.parse.unquote(uddg))
                if dom and dom not in seen and not bl.is_blocked(dom):
                    seen.add(dom)
                    found.append((dom, ""))
            for href in re.findall(r'href=["\'](https?://[^"\']+)["\']', page, re.I):
                dom = normalize_domain(href)
                if dom and dom not in seen and not bl.is_blocked(dom):
                    seen.add(dom)
                    found.append((dom, ""))
                    if len(found) >= limit:
                        break
            for em in re.findall(r"[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,24})", page):
                dom = normalize_domain(em)
                if dom and dom not in seen and not bl.is_blocked(dom):
                    seen.add(dom)
                    found.append((dom, ""))
    except HTTPError as exc:
        retry_after = exc.headers.get("Retry-After") if exc.headers else None
        record_http_cooldown(url, exc.code, retry_after)
    except Exception:
        pass

    if not found:
        bing_url = f"https://www.bing.com/search?q={quote_plus(query)}&count=25"
        if not bl.is_blocked(bing_url):
            try:
                breq = Request(
                    bing_url,
                    headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"},
                )
                with urlopen(breq, timeout=12) as bresp:
                    bpage = bresp.read().decode("utf-8", errors="ignore")
                    for href in re.findall(r'href=["\'](https?://[^"\']+)["\']', bpage, re.I):
                        dom = normalize_domain(href)
                        if dom and dom not in seen and not bl.is_blocked(dom):
                            seen.add(dom)
                            found.append((dom, ""))
                            if len(found) >= limit:
                                break
            except HTTPError as exc:
                record_http_cooldown(bing_url, exc.code, exc.headers.get("Retry-After") if exc.headers else None)
            except Exception:
                pass
    return found


def _fetch_from_crt_sh(keyword: str, limit: int = 25, tld: str = "com") -> list[tuple[str, str]]:
    bl = _active_blocklist()
    query = f"%{keyword}%.{tld}"
    url = f"https://crt.sh/?q={quote_plus(query)}&output=json"
    if bl.is_blocked(url):
        return []
    req = Request(url, headers={"User-Agent": "NomadikSentinelScraper/1.0 (+https://nomadik.site)"})
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    try:
        with urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
            for entry in payload:
                name_val = str(entry.get("name_value", ""))
                for candidate in name_val.splitlines():
                    dom = normalize_domain(candidate)
                    if dom and dom not in seen:
                        seen.add(dom)
                        if bl.is_blocked(dom):
                            continue
                        found.append((dom, ""))
                        if len(found) >= limit:
                            return found
    except HTTPError as exc:
        retry_after = exc.headers.get("Retry-After") if exc.headers else None
        record_http_cooldown(url, exc.code, retry_after)
    except Exception:
        pass
    return found


def _fetch_from_certspotter(keyword: str, limit: int = 25, tld: str = "com") -> list[tuple[str, str]]:
    bl = _active_blocklist()
    url = (
        f"https://api.certspotter.com/v1/issuances?domain={quote_plus(keyword + '.' + tld)}"
        f"&include_subdomains=true&expand=dns_names"
    )
    if bl.is_blocked(url):
        return []
    req = Request(url, headers={"User-Agent": "NomadikSentinelScraper/1.0 (+https://nomadik.site)"})
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    try:
        with urlopen(req, timeout=12) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
            for entry in payload:
                for candidate in entry.get("dns_names", []):
                    dom = normalize_domain(candidate)
                    if dom and dom not in seen:
                        seen.add(dom)
                        if bl.is_blocked(dom):
                            continue
                        found.append((dom, ""))
                        if len(found) >= limit:
                            return found
    except HTTPError as exc:
        retry_after = exc.headers.get("Retry-After") if exc.headers else None
        record_http_cooldown(url, exc.code, retry_after)
    except Exception:
        pass
    return found


_NOISE_DISCOVERY_HOSTS = {
    "github.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "npmjs.com",
    "www.npmjs.com",
    "registry.npmjs.org",
    "pypi.org",
    "huggingface.co",
    "x.com",
    "twitter.com",
    "discord.com",
    "discord.gg",
    "youtube.com",
    "youtu.be",
    "wikipedia.org",
    "modelcontextprotocol.io",
    "spec.modelcontextprotocol.io",
}


def _is_noise_discovery_domain(dom: str) -> bool:
    if not dom or "." not in dom:
        return True
    return dom in _NOISE_DISCOVERY_HOSTS or any(
        dom.endswith(f".{h}") for h in _NOISE_DISCOVERY_HOSTS
    )


def _extract_domains_from_registry_payload(raw_text: str, is_json_endpoint: bool) -> list[str]:
    extracted: list[str] = []
    if is_json_endpoint:
        try:
            data = json.loads(raw_text)
        except Exception:
            data = None
        if isinstance(data, dict):
            for obj in data.get("objects") or []:
                if isinstance(obj, dict):
                    pkg = obj.get("package") if isinstance(obj.get("package"), dict) else obj
                    links = pkg.get("links") if isinstance(pkg, dict) and isinstance(pkg.get("links"), dict) else {}
                    for key in ("homepage", "repository", "url", "website", "endpoint"):
                        val = links.get(key) if key in links else pkg.get(key) if isinstance(pkg, dict) else None
                        if isinstance(val, str) and val.strip():
                            dom = normalize_domain(val)
                            if dom and not _is_noise_discovery_domain(dom):
                                extracted.append(dom)
            for key in ("servers", "items", "results", "data"):
                rows = data.get(key)
                if isinstance(rows, list):
                    for row in rows:
                        if isinstance(row, dict):
                            for field_name in ("url", "homepage", "website", "domain", "server_url", "endpoint"):
                                val = row.get(field_name)
                                if isinstance(val, str) and val.strip():
                                    dom = normalize_domain(val)
                                    if dom and not _is_noise_discovery_domain(dom):
                                        extracted.append(dom)
    for link in re.findall(r"https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}(?:/[^\s)\]>\"\'`]*)?", raw_text):
        dom = normalize_domain(link)
        if dom and not _is_noise_discovery_domain(dom):
            extracted.append(dom)
    return extracted


def _fetch_from_mcp_registries(limit: int = 80) -> list[tuple[str, str]]:
    """Discover real B2B AI/SaaS domains hosting MCP servers via npm registry JSON, directories & GitHub MCP lists."""
    bl = _active_blocklist()
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    sources = [
        "https://registry.npmjs.org/-/v1/search?text=mcp-server&size=100",
        "https://registry.npmjs.org/-/v1/search?text=modelcontextprotocol&size=100",
        "https://raw.githubusercontent.com/punkpeye/awesome-mcp-servers/main/README.md",
        "https://mcp.so/api/servers?limit=50",
    ]
    for src_url in sources:
        if bl.is_blocked(src_url) or len(found) >= limit:
            continue
        req = Request(src_url, headers={"User-Agent": "NomadikSentinelScraper/1.0 (+https://nomadik.site)"})
        try:
            with urlopen(req, timeout=12) as resp:
                raw = resp.read(750_000).decode("utf-8", errors="ignore")
            is_json = "registry.npmjs.org" in src_url or "/api/" in src_url
            for dom in _extract_domains_from_registry_payload(raw, is_json_endpoint=is_json):
                if dom not in seen and not bl.is_blocked(dom):
                    seen.add(dom)
                    found.append((dom, ""))
                if len(found) >= limit:
                    break
        except HTTPError as exc:
            record_http_cooldown(src_url, exc.code, exc.headers.get("Retry-After") if exc.headers else None)
        except Exception:
            continue
    return found


def fetch_candidate_domains(db_path: Path = DB_PATH) -> list[tuple[str, str]]:
    bl = _active_blocklist()
    existing = _get_existing_domains(db_path)
    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add_pair(dom: str, email: str) -> bool:
        clean_dom = normalize_domain(dom)
        if (
            clean_dom
            and not _is_noise_discovery_domain(clean_dom)
            and clean_dom not in seen
            and clean_dom not in existing
            and not bl.is_blocked(clean_dom)
        ):
            seen.add(clean_dom)
            candidates.append((clean_dom, (email or "").strip().lower()))
            return True
        return False

    env_domains = os.getenv("SEED_DOMAINS", "")
    for raw in env_domains.split(","):
        dom = normalize_domain(raw)
        if dom:
            add_pair(dom, "")

    if AUTO_DISCOVER:
        target_pool = MAX_NEW_LEADS * 4
        if not SKIP_SEARCH_QUERIES and SEARCH_QUERIES:
            shuffled_queries = list(SEARCH_QUERIES)
            random.shuffle(shuffled_queries)
            for q in shuffled_queries[:14]:
                if len(candidates) >= target_pool:
                    break
                for dom, email in _fetch_from_search(q, limit=25):
                    add_pair(dom, email)
                time.sleep(0.4)

        shuffled_keywords = list(DISCOVERY_KEYWORDS)
        random.shuffle(shuffled_keywords)
        is_ai_profile = TARGET_PROFILE in {"ai", "ai_saas", "mcp", "saas"}
        if is_ai_profile:
            mcp_seeds: list[str] = []
            for dom, email in _fetch_from_mcp_registries(limit=120):
                if len(candidates) >= target_pool:
                    break
                if add_pair(dom, email):
                    mcp_seeds.append(dom)
            for base_dom in mcp_seeds[:25]:
                if len(candidates) >= target_pool:
                    break
                parts = base_dom.split(".")
                if len(parts) >= 2:
                    apex = ".".join(parts[-2:])
                    for prefix in ("mcp", "agent"):
                        sub = f"{prefix}.{apex}"
                        if len(candidates) >= target_pool:
                            break
                        add_pair(sub, "")

        tlds = ("ai", "io", "com", "dev", "app") if is_ai_profile else ("com",)
        for kw in shuffled_keywords[:16]:
            if len(candidates) >= target_pool:
                break
            for tld in tlds:
                if len(candidates) >= target_pool:
                    break
                batch = _fetch_from_crt_sh(kw, limit=25, tld=tld)
                if not batch:
                    batch = _fetch_from_certspotter(kw, limit=25, tld=tld)
                for dom, email in batch:
                    add_pair(dom, email)
                time.sleep(0.4)

        file_records = [] if is_ai_profile else _load_from_file(PROSPECTS_FILE)
        if file_records:
            random.shuffle(file_records)
            for dom, email in file_records[:60]:
                add_pair(dom, email)

    return candidates
