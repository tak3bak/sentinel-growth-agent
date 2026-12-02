#!/usr/bin/env python3
import sys
from datetime import datetime, timezone
from sentinel_core.config import DB_PATH
from sentinel_core.db import connect_db

if len(sys.argv) < 2:
    print("Usage: python3 mark_replied.py <email_or_domain>")
    sys.exit(1)

target = sys.argv[1].strip().lower()
conn = connect_db(DB_PATH)
try:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    cur = conn.execute(
        "UPDATE leads SET status='REPLIED', replied_at=?, last_contacted_at=?, updated_at=? "
        "WHERE (lower(contact_email)=? OR lower(domain)=?) AND status NOT IN ('REPLIED','CONVERTED');",
        (now, now, now, target, target),
    )
    conn.commit()
    print(f"Marked {cur.rowcount} lead(s) as REPLIED for {target}")
finally:
    conn.close()
