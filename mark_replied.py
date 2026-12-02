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

def clear_replied_domain(domain: str, db_path=None) -> int:
    target = (domain or '').strip().lower()
    if not target:
        return 0
    from datetime import datetime, timezone
    from sentinel_core.config import DB_PATH
    from sentinel_core.db import connect_db
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = connect_db(db_path or DB_PATH)
    cur = conn.execute(
        "UPDATE leads SET status = 'DISPATCHED', outreach_notes = COALESCE(outreach_notes || ' | ', '') || ?, updated_at = ? WHERE LOWER(COALESCE(domain, '')) = ? AND UPPER(COALESCE(status, '')) = 'REPLIED'",
        (f'cleared REPLIED status at {now_iso}', now_iso, target),
    )
    conn.commit()
    count = cur.rowcount
    conn.close()
    return count

if __name__ == '__main__':
    import sys
    if len(sys.argv) >= 3 and sys.argv[1] == '--clear-replied':
        print('Cleared rows:', clear_replied_domain(sys.argv[2]))
