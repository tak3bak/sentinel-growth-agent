#!/usr/bin/env python3
import os
import subprocess
import sys
import time

from sentinel_core.config import BASE_DIR, ENV_PATH, load_env

load_env(ENV_PATH, override=True)

FULL_STEPS = [
    ("auto_scraper.py", []),
    ("triage_scorer.py", []),
    ("pipeline_orchestrator.py", ["--send"]),
    ("sync_replies.py", []),
    ("warm_clicker_checkin.py", []),
    ("followup_engine.py", []),
]

WARM_REPLY_STEPS = [
    ("sync_replies.py", []),
    ("warm_clicker_checkin.py", []),
]


def _run_steps(steps: list[tuple[str, list[str]]], label: str) -> None:
    print(f"\n[*] Triggering {label} at {time.strftime('%Y-%m-%d %H:%M:%S')}", flush=True)
    for script_name, args in steps:
        try:
            subprocess.run([sys.executable, str(BASE_DIR / script_name), *args], check=False)
        except Exception as exc:
            print(f"[-] Step error ({script_name}): {exc}", flush=True)


def main() -> None:
    full_interval = int(os.getenv("DAEMON_INTERVAL_SEC", "1800"))
    warm_interval = int(os.getenv("WARM_POLL_SEC", "60"))
    print(
        f"[*] Starting Nomadik Security Sentinel autonomous growth daemon "
        f"(full={full_interval}s, warm/reply={warm_interval}s)...",
        flush=True,
    )

    last_full_run = 0.0
    while True:
        now = time.monotonic()
        try:
            if last_full_run == 0.0 or (now - last_full_run) >= full_interval:
                _run_steps(FULL_STEPS, "full scraper + triage + dispatch + warm/reply + follow-up cycle")
                last_full_run = time.monotonic()
            else:
                _run_steps(WARM_REPLY_STEPS, "fast warm clicker & reply sync pass")
        except Exception as exc:
            print(f"[-] Pipeline execution error: {exc}", flush=True)

        sleep_for = max(5, min(warm_interval, full_interval))
        print(f"[*] Sleeping for {sleep_for}s...", flush=True)
        time.sleep(sleep_for)


if __name__ == "__main__":
    main()
