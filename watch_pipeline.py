#!/usr/bin/env python3
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import time

from sentinel_core.config import BASE_DIR, ENV_PATH, load_env

load_env(ENV_PATH, override=True)

PIPELINE_INTERVAL_SEC = max(60, int(os.getenv("PIPELINE_INTERVAL_SEC", "900")))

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

_LOCK_HANDLE = None


def _get_lock_dir() -> Path:
    env_tmp = os.environ.get("TMPDIR")
    if env_tmp and Path(env_tmp).exists():
        return Path(env_tmp)
    prefix_tmp = Path(os.environ.get("PREFIX", "/data/data/com.termux/files/usr")) / "tmp"
    lock_dir = prefix_tmp if prefix_tmp.exists() else Path("/tmp")
    lock_dir.mkdir(parents=True, exist_ok=True)
    return lock_dir


def _acquire_singleton_lock() -> None:
    global _LOCK_HANDLE
    lock_path = _get_lock_dir() / "nomadik_watch_pipeline.lock"

    handle = open(lock_path, "w", encoding="utf-8")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        print(f"[*] Another watch_pipeline.py instance holds {lock_path}; exiting.", flush=True)
        sys.exit(0)

    handle.seek(0)
    handle.truncate()
    handle.write(f"{os.getpid()}\n")
    handle.flush()
    _LOCK_HANDLE = handle


@contextmanager
def _shared_outreach_lock(label: str):
    lock_path = _get_lock_dir() / "nomadik-outreach.lock"
    with open(lock_path, "w", encoding="utf-8") as handle:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"[*] Shared lock {lock_path} busy; skipping {label}.", flush=True)
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _run_steps(steps: list[tuple[str, list[str]]], label: str) -> None:
    with _shared_outreach_lock(label) as acquired:
        if not acquired:
            return
        print(f"\n[*] Triggering {label} at {time.strftime('%Y-%m-%d %H:%M:%S')}", flush=True)
        for script_name, args in steps:
            try:
                subprocess.run([sys.executable, str(BASE_DIR / script_name), *args], check=False)
            except Exception as exc:
                print(f"[-] Step error ({script_name}): {exc}", flush=True)


def main() -> None:
    _acquire_singleton_lock()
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
