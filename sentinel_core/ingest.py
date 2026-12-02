from __future__ import annotations

import datetime
import json
import logging
import os
import sqlite3
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.request import Request, urlopen

from .config import BASE_DIR, load_env
from .db import connect_db, get_table_columns
from .enrichment import enrich_domain_metadata, is_dns_live
from .scraper_constants import ENRICH_WORKERS, MAX_NEW_LEADS, REQUIRE_VERIFIED_EMAIL


def sync_brevo_bounces(db_path: Path) -> int:
    """Pull recent hardBounces from Brevo API and mark matching leads BOUNCED."""
    load_env(BASE_DIR / ".env")
    api_key = os.getenv("BREVO_API_KEY", "").strip()
    if not api_key or not db_path.exists():
        return 0

    url = "https://api.brevo.com/v3/smtp/statistics/events?event=hardBounces&limit=100"
    req = Request(url, headers={"accept": "application/json", "api-key": api_key})
    try:
        with urlopen(req, timeout=8) as resp:
            events = json.loads(resp.read().decode("utf-8")).get("events", [])
    except Exception:
        return 0

    bounced_emails = {str(ev.get("email", "")).strip().lower() for ev in events if ev.get("email")}
    if not bounced_emails:
        return 0

    conn = connect_db(db_path)
    cursor = conn.cursor()
    updated = 0
    for em in bounced_emails:
        cursor.execute(
            "UPDATE leads SET status='BOUNCED' WHERE LOWER(contact_email)=? AND status NOT IN ('BOUNCED', 'CONVERTED');",
            (em,),
        )
        updated += cursor.rowcount
    conn.commit()
    conn.close()
    if updated:
        logging.info(f"Synced {updated} Brevo hard-bounce(s) into {db_path.name}.")
    return updated


def _probe_candidate(pair: tuple[str, str]) -> tuple[str, str, str] | None:
    clean_domain, explicit_email = pair
    if not is_dns_live(clean_domain):
        return None
    company_name, scraped_email = enrich_domain_metadata(clean_domain)
    contact = explicit_email or scraped_email
    if not contact:
        if REQUIRE_VERIFIED_EMAIL:
            return None
        contact = f"info@{clean_domain}"
    return clean_domain, company_name, contact


def ingest_domains(db_path: Path, candidates: list[tuple[str, str]]) -> int:
    if not candidates:
        logging.info("No candidate domains discovered.")
        return 0

    conn = connect_db(db_path)
    cursor = conn.cursor()
    cols = get_table_columns(conn, "leads")
    existing = {
        row[0].strip().lower()
        for row in cursor.execute("SELECT domain FROM leads WHERE domain IS NOT NULL").fetchall()
    }

    unseen = [(d, e) for d, e in candidates if d not in existing]
    if not unseen:
        conn.close()
        return 0

    inserted_count = 0
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    with ThreadPoolExecutor(max_workers=ENRICH_WORKERS) as pool:
        futures = [pool.submit(_probe_candidate, pair) for pair in unseen[: MAX_NEW_LEADS * 4]]
        for fut in as_completed(futures):
            if inserted_count >= MAX_NEW_LEADS:
                break
            res = fut.result()
            if not res:
                continue
            clean_domain, company_name, contact = res
            if clean_domain in existing:
                continue

            lead_id = f"lead_{uuid.uuid4().hex[:8]}"
            if "company_name" in cols:
                query = """
                INSERT INTO leads (
                    id, domain, company_name, email, contact_email, recipient_email,
                    status, sequence_step, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 0, ?, ?)
                """
                params = (lead_id, clean_domain, company_name, contact, contact, contact, now, now)
            else:
                query = """
                INSERT INTO leads (
                    id, domain, email, contact_email, recipient_email,
                    status, sequence_step, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'PENDING', 0, ?, ?)
                """
                params = (lead_id, clean_domain, contact, contact, contact, now, now)

            try:
                cursor.execute(query, params)
                existing.add(clean_domain)
                inserted_count += 1
                logging.info(
                    f"Queued lead: [{lead_id}] {clean_domain} ({company_name}) -> {contact} (PENDING)"
                )
            except sqlite3.IntegrityError:
                continue
            except Exception as exc:
                logging.error(f"Error inserting domain {clean_domain}: {exc}")

    conn.commit()
    conn.close()
    return inserted_count
