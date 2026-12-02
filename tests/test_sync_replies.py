import sqlite3
import sync_replies as sr


def _create_leads_db(db_path):
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE leads (
            id TEXT PRIMARY KEY,
            company_name TEXT,
            domain TEXT,
            email TEXT,
            contact_email TEXT,
            status TEXT,
            sequence_step INTEGER DEFAULT 0,
            dispatched_at TEXT,
            last_contacted_at TEXT,
            replied_at TEXT,
            updated_at TEXT
        )
        """
    )
    conn.execute(
        """
        INSERT INTO leads (
            id, company_name, domain, email, contact_email,
            status, sequence_step, dispatched_at, last_contacted_at, replied_at, updated_at
        ) VALUES (
            'lead_test_1', 'Example AI', 'example.ai', 'team@example.ai', 'team@example.ai',
            'DISPATCHED', 1, '2026-12-01 10:00:00', NULL, NULL, '2026-12-01 10:00:00'
        )
        """
    )
    conn.commit()
    conn.close()


def test_sync_replies_worker_fallback_and_timestamps(tmp_path, monkeypatch):
    db_path = tmp_path / "leads.db"
    _create_leads_db(db_path)

    monkeypatch.setattr(sr, "load_env", lambda: None)
    monkeypatch.setenv("REPLY_TRACKER_URL", "https://nomadik-reply-tracker.example.workers.dev")
    monkeypatch.setenv("REPLY_SYNC_TOKEN", "test-sync-token")
    monkeypatch.setenv("CF_TOK", "test-cf-token")
    monkeypatch.setenv("CF_ACCOUNT_ID", "test-account-id")
    monkeypatch.setenv("NOMADIK_REPLIES_KV_ID", "test-kv-id")
    monkeypatch.delenv("IMAP_USER", raising=False)
    monkeypatch.delenv("IMAP_PASSWORD", raising=False)

    worker_called = {"count": 0}
    kv_called = {"count": 0}

    def fake_worker(url, token):
        worker_called["count"] += 1
        raise RuntimeError("simulated worker outage")

    def fake_kv(cf_token, account_id="", namespace_title="NOMADIK_REPLIES", namespace_id=""):
        kv_called["count"] += 1
        return {"founder@example.ai"}

    monkeypatch.setattr(sr, "fetch_cf_worker_senders", fake_worker)
    monkeypatch.setattr(sr, "fetch_cf_kv_senders", fake_kv)

    updated_count = sr.sync_replies(db_path=db_path)

    assert worker_called["count"] == 1
    assert kv_called["count"] == 1
    assert updated_count == 1

    conn = sqlite3.connect(str(db_path))
    row = conn.execute(
        "SELECT status, sequence_step, replied_at, last_contacted_at, updated_at FROM leads WHERE id = 'lead_test_1'"
    ).fetchone()
    conn.close()

    assert row is not None
    status, sequence_step, replied_at, last_contacted_at, updated_at = row
    assert status == "REPLIED"
    assert sequence_step == 1
    assert replied_at is not None and replied_at != ""
    assert last_contacted_at == replied_at
    assert updated_at == replied_at
