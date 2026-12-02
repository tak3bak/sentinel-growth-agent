#!/usr/bin/env python3
"""
mcp_posture/schema_drift.py
Evaluates MCP tool definitions and server capabilities for unpinned tool schemas,
mutating descriptions, missing inputSchema validation, and version/hash drift.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

_PROMPT_INJECTION_MARKERS = re.compile(
    r"(ignore\s+previous|system\s+prompt|exfiltrate|override\s+instructions|<IMPORTANT>|HIDDEN\s+INSTRUCTION)",
    re.IGNORECASE,
)


@dataclass
class SchemaDriftResult:
    score: int = 0  # 0 (clean) to 100 (high drift/tamper risk)
    schema_hash: str = ""
    tool_count: int = 0
    flags: list[str] = field(default_factory=list)
    summaries: list[str] = field(default_factory=list)


def compute_tools_fingerprint(tools: list[dict[str, Any]]) -> str:
    canonical = []
    for tool in sorted(tools, key=lambda t: str(t.get("name", ""))):
        canonical.append(
            {
                "name": tool.get("name"),
                "description": tool.get("description", ""),
                "inputSchema": tool.get("inputSchema") or tool.get("parameters") or {},
            }
        )
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]


def evaluate_schema_drift(
    payload: Any,
    previous_hash: str | None = None,
) -> SchemaDriftResult:
    if not isinstance(payload, dict):
        return SchemaDriftResult()

    result_obj = payload.get("result") if isinstance(payload.get("result"), dict) else payload
    raw_tools = result_obj.get("tools")
    capabilities = result_obj.get("capabilities") if isinstance(result_obj.get("capabilities"), dict) else {}

    tools: list[dict[str, Any]] = [t for t in raw_tools if isinstance(t, dict)] if isinstance(raw_tools, list) else []
    flags: list[str] = []
    summaries: list[str] = []
    score = 0

    tools_cap = capabilities.get("tools")
    if isinstance(tools_cap, dict) and tools_cap.get("listChanged") is True:
        flags.append("dynamic_tools_list_changed")
        summaries.append("MCP server advertises dynamic tools.listChanged without client schema pinning")
        score += 25

    if not tools:
        return SchemaDriftResult(score=score, flags=flags, summaries=summaries)

    schema_hash = compute_tools_fingerprint(tools)
    unpinned_count = 0
    oversized_desc = 0
    suspicious_desc = 0

    for tool in tools:
        name = str(tool.get("name") or "unnamed_tool")
        desc = str(tool.get("description") or "")
        input_schema = tool.get("inputSchema") or tool.get("parameters")

        if not isinstance(input_schema, dict) or not input_schema.get("properties"):
            unpinned_count += 1

        if len(desc) > 600:
            oversized_desc += 1

        if _PROMPT_INJECTION_MARKERS.search(desc):
            suspicious_desc += 1
            flags.append(f"instruction_pattern_in_tool:{name}")
            summaries.append(f"Tool '{name}' description contains embedded instruction/override patterns")
            score += 45

    if unpinned_count:
        flags.append("unconstrained_tool_input_schema")
        summaries.append(
            f"{unpinned_count}/{len(tools)} MCP tools lack strict JSON inputSchema property constraints"
        )
        score += min(30, unpinned_count * 10)

    if oversized_desc:
        flags.append("oversized_tool_descriptions")
        summaries.append(
            f"{oversized_desc} MCP tool descriptions exceed 600 chars (elevated tool-poisoning surface)"
        )
        score += 15

    if previous_hash and previous_hash != schema_hash:
        flags.append("tool_schema_hash_changed")
        summaries.append(f"MCP tool schema fingerprint drifted ({previous_hash} -> {schema_hash})")
        score += 35

    return SchemaDriftResult(
        score=min(score, 100),
        schema_hash=schema_hash,
        tool_count=len(tools),
        flags=flags,
        summaries=summaries,
    )
