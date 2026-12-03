#!/usr/bin/env python3
"""
mcp_posture/sandbox_exposure.py
Detects sandbox and network boundary leaks in MCP manifests and responses:
local loopback/stdio bridge leakage, internal RFC1918/metadata URIs, and permissive CORS on MCP routes.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

_INTERNAL_URI_RE = re.compile(
    r"(?:https?|ws|wss|stdio|unix)://(?:"
    r"localhost|127\.0\.0\.1|0\.0\.0\.0|[::1]|"
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"169\.254\.169\.254|"
    r"[a-z0-9.-]+\.(?:internal|local|corp|lan)"
    r")(?::\d+)?",
    re.IGNORECASE,
)


@dataclass
class SandboxExposureResult:
    flags: list[str] = field(default_factory=list)
    summaries: list[str] = field(default_factory=list)
    highest_severity: str | None = None


def _is_oauth_metadata_path(path: str) -> bool:
    path_lower = (path or "").lower()
    return "/.well-known/oauth-protected-resource" in path_lower


def _looks_like_mcp_surface(path: str, lower_headers: dict[str, str], payload: Any, raw_text: str) -> bool:
    if "mcp-session-id" in lower_headers:
        return True
    path_lower = (path or "").lower()
    if path_lower.endswith(("/mcp", "/.well-known/mcp.json")) or _is_oauth_metadata_path(path_lower):
        return True
    if isinstance(payload, dict):
        if any(k in payload for k in ("jsonrpc", "capabilities", "tools", "serverInfo", "protocolVersion", "transport")):
            return True
        result_obj = payload.get("result")
        if isinstance(result_obj, dict) and any(k in result_obj for k in ("capabilities", "tools", "serverInfo", "protocolVersion")):
            return True
    text_sample = (raw_text or "")[:4096].lower()
    if path_lower.endswith("/sse") and ("event: endpoint" in text_sample or '"jsonrpc"' in text_sample):
        return True
    return False


def evaluate_sandbox_exposure(
    path: str,
    headers: dict[str, str],
    payload: Any,
    raw_text: str = "",
) -> SandboxExposureResult:
    flags: list[str] = []
    summaries: list[str] = []
    severities: list[str] = []
    lower_headers = {k.lower(): v for k, v in (headers or {}).items()}

    blob = json.dumps(payload) if isinstance(payload, (dict, list)) else (raw_text or "")
    internal_matches = sorted(set(_INTERNAL_URI_RE.findall(blob)))
    if internal_matches:
        flags.append("internal_network_or_loopback_uri_leaked")
        sample = ", ".join(internal_matches[:3])
        summaries.append(
            f"MCP/AI metadata leaks internal or loopback endpoint references ({sample})"
        )
        severities.append("high")

    if isinstance(payload, dict):
        transport = str(payload.get("transport") or "").lower()
        if transport == "stdio" or ("command" in payload and "args" in payload):
            flags.append("stdio_subprocess_manifest_exposed")
            summaries.append(
                "Local stdio MCP process configuration (command/args) exposed on public web path"
            )
            severities.append("high")

    acao = lower_headers.get("access-control-allow-origin", "").strip()
    if acao and _looks_like_mcp_surface(path, lower_headers, payload, raw_text):
        if not (_is_oauth_metadata_path(path) and acao == "*"):
            flags.append("cross_origin_mcp_bridge_exposed")
            summaries.append(
                f"MCP transport endpoint ({path}) exposes Access-Control-Allow-Origin: {acao} to browser contexts"
            )
            severities.append("high" if acao != "*" else "medium")

    rank = {"high": 0, "medium": 1, "low": 2}
    highest = min(severities, key=lambda s: rank.get(s, 9)) if severities else None
    return SandboxExposureResult(flags=flags, summaries=summaries, highest_severity=highest)
