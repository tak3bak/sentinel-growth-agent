import os
import requests
import logging

logger = logging.getLogger("sentinel_mesh")

def get_sentinel_key() -> str:
    key = os.getenv("SENTINEL_API_KEY")
    if key:
        return key

    candidate_paths = [
        os.path.expanduser("~/projects/security-sentinel/config.env"),
        os.path.expanduser("~/projects/security-sentinel/.env"),
    ]
    for path in candidate_paths:
        if os.path.exists(path):
            try:
                with open(path) as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("SENTINEL_API_KEY="):
                            return line.split("=", 1)[1].strip('"\'')
            except Exception:
                pass
    return "dev-sentinel-api-key"
