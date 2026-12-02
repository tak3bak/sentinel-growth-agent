#!/usr/bin/env python3
"""
mcp_posture/auth_scoping.py
Checks MCP OAuth Protected Resource Metadata, HTTP authentication headers,
and unauthenticated JSON-RPC responses for overly broad scopes or missing auth enforcement.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

BROAD_SCOPE_TOKENS = {"*", "all", "admin", "root", "superuser", "full_access", "mcp:*", "tools:*"}


@dataclass
class AuthScopingResult:
    flags: list[str] = field(default_factory=list)
    summaries: list[str] = field(default_factory=list)
    highest_severity: str | None = None


def evaluate_auth_scoping(
    path: str,
    status_code: int,
    headers: dict[str, str],
    payload: Any,
) -> AuthScopingResult:
    flags: list[str] = []
    summaries: list[str] = []
    severities: list[str] = []
    lower_headers = {k.lower(): v for k, v in headers.items()}

    if isinstance(payload, dict) and "oauth-protected-resource" in path:
        scopes = payload.get("scopes_supported")
        if isinstance(scopes, list):
            normalized_scopes = {str(s).strip().lower() for s in scopes}
            broad = sorted(BROAD_SCOPE_TOKENS.intersection(normalized_scopes))
            if broad:
                flags.append("wildcard_oauth_scopes")
                summaries.append(
                    f"MCP OAuth metadata advertises overly broad scopes ({', '.join(broad)})"
                )
                severities.append("high")

        bearer_methods = payload.get("bearer_methods_supported")
        if isinstance(bearer_methods, list) and "query" in [str(m).lower() for m in bearer_methods]:
            flags.append("bearer_token_in_query")
            summaries.append("MCP OAuth metadata permits bearer tokens in URL query parameters")
            severities.append("medium")

        auth_servers = payload.get("authorization_servers")
        if isinstance(auth_servers, list):
            insecure = [s for s in auth_servers if isinstance(s, str) and s.startswith("http://")]
            if insecure:
                flags.append("cleartext_authorization_server")
                summaries.append("MCP OAuth metadata references non-TLS (http://) authorization server")
                severities.append("high")

    is_mcp_rpc_or_stream = path.endswith("/mcp") or path.endswith("/sse")
    if is_mcp_rpc_or_stream and status_code in (200, 202):
        has_www_auth = "www-authenticate" in lower_headers
        if not has_www_auth and isinstance(payload, dict) and (
            "result" in payload or "tools" in payload or "serverInfo" in payload
        ):
            flags.append("unauthenticated_mcp_execution")
            summaries.append(
                f"MCP endpoint ({path}) accepted unauthenticated request without WWW-Authenticate challenge"
            )
            severities.append("high")

    rank = {"high": 0, "medium": 1, "low": 2}
    highest = min(severities, key=lambda s: rank.get(s, 9)) if severities else None
    return AuthScopingResult(flags=flags, summaries=summaries, highest_severity=highest)
