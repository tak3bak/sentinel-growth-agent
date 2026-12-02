#!/usr/bin/env python3
"""
mcp_posture/__init__.py
Unified runner combining schema_drift, auth_scoping, and sandbox_exposure checks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .auth_scoping import AuthScopingResult, evaluate_auth_scoping
from .sandbox_exposure import SandboxExposureResult, evaluate_sandbox_exposure
from .schema_drift import SchemaDriftResult, compute_tools_fingerprint, evaluate_schema_drift


@dataclass
class McpPostureBundle:
    schema_drift: SchemaDriftResult = field(default_factory=SchemaDriftResult)
    auth_scoping: AuthScopingResult = field(default_factory=AuthScopingResult)
    sandbox_exposure: SandboxExposureResult = field(default_factory=SandboxExposureResult)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_drift_score": self.schema_drift.score,
            "schema_hash": self.schema_drift.schema_hash,
            "tool_count": self.schema_drift.tool_count,
            "schema_drift_flags": self.schema_drift.flags,
            "auth_scoping_flags": self.auth_scoping.flags,
            "sandbox_exposure_flags": self.sandbox_exposure.flags,
        }


def run_mcp_posture_checks(
    path: str,
    status_code: int,
    headers: dict[str, str],
    payload: Any,
    raw_text: str = "",
    previous_schema_hash: str | None = None,
) -> McpPostureBundle:
    return McpPostureBundle(
        schema_drift=evaluate_schema_drift(payload, previous_hash=previous_schema_hash),
        auth_scoping=evaluate_auth_scoping(path, status_code, headers, payload),
        sandbox_exposure=evaluate_sandbox_exposure(path, headers, payload, raw_text=raw_text),
    )


__all__ = [
    "AuthScopingResult",
    "McpPostureBundle",
    "SandboxExposureResult",
    "SchemaDriftResult",
    "compute_tools_fingerprint",
    "evaluate_auth_scoping",
    "evaluate_sandbox_exposure",
    "evaluate_schema_drift",
    "run_mcp_posture_checks",
]
