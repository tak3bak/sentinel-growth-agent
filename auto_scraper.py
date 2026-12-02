#!/usr/bin/env python3
"""
Autonomous Prospect Discovery & Contact Enrichment Engine for Nomadik Security Operations.
Thin entrypoint delegating to sentinel_core.{discovery,enrichment,ingest}.
"""
from __future__ import annotations

import logging
import sys

from sentinel_core.config import load_env
from sentinel_core.discovery import (
    _fetch_from_certspotter,
    _fetch_from_crt_sh,
    _fetch_from_mcp_registries,
    _fetch_from_search,
    _get_existing_domains,
    _load_from_file,
    fetch_candidate_domains,
    record_http_cooldown,
)
from sentinel_core.enrichment import (
    _clean_company_name,
    enrich_domain_metadata,
    is_dns_live,
    normalize_domain,
)
from sentinel_core.ingest import (
    _probe_candidate,
    ingest_domains,
    sync_brevo_bounces,
)
from sentinel_core.scraper_constants import (
    AUTO_DISCOVER,
    BASE_DIR,
    BLOCKLIST,
    DB_PATH,
    DISCOVERY_KEYWORDS,
    ENRICH_WORKERS,
    EXCLUDED_DOMAINS,
    LOG_PATH,
    MAX_NEW_LEADS,
    PROSPECTS_FILE,
    REQUIRE_VERIFIED_EMAIL,
    SEARCH_QUERIES,
    SKIP_SEARCH_QUERIES,
    TARGET_PROFILE,
    VERIFY_DNS,
)

load_env(BASE_DIR / ".env.local", override=True)
load_env(BASE_DIR / ".env", override=False)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_PATH, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)


def main() -> None:
    logging.info(f"--- Starting auto_scraper pipeline run (profile={TARGET_PROFILE}) ---")
    if not DB_PATH.exists():
        logging.error(f"Database {DB_PATH} not found!")
        sys.exit(1)

    sync_brevo_bounces(DB_PATH)
    candidates = fetch_candidate_domains(DB_PATH)
    logging.info(f"Discovered {len(candidates)} candidate domain(s); probing concurrently...")
    added = ingest_domains(DB_PATH, candidates)
    logging.info(f"Scraper execution complete. Added {added} new domain(s) to {DB_PATH.name}.")


if __name__ == "__main__":
    main()
