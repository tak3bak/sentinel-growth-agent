#!/usr/bin/env python3
import os
import subprocess
import sys
import time
from sentinel_core.config import BASE_DIR, ENV_PATH, load_env

load_env(ENV_PATH, override=True)

STEPS = [
    ("auto_scraper.py", []),
    ("triage_scorer.py", []),
    ("pipeline_orchestrator.py", ["--send"]),
    ("sync_replies.py", []),
    ("warm_clicker_checkin.py", []),
    ("followup_engine.py", []),
]


def main() -> None:
    interval = int(os.getenv("DAEMON_INTERVAL_SEC", "1800"))
    print(
        "[*] Starting Nomadik Security Sentinel autonomous growth daemon (LIVE --send + follow-up mode)...",
        flush=True,
    )
    while True:
        try:
            print(
                f"\n[*] Triggering scraper + orchestrator + follow-up cycle at {time.strftime('%Y-%m-%d %H:%M:%S')}",
                flush=True,
            )
            for script_name, args in STEPS:
                subprocess.run([sys.executable, str(BASE_DIR / script_name), *args], check=False)
        except Exception as e:
            print(f"[-] Pipeline execution error: {e}", flush=True)

        print(f"[*] Sleeping for {interval // 60} minutes...", flush=True)
        time.sleep(interval)


if __name__ == "__main__":
    main()
