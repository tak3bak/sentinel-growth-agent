import json
import asyncio
import httpx
from mcp_ai_scanner import AsyncMcpAiScanner


def _build_mock_transport(tools_payload: list[dict], session_id: str = "sess-abc-123") -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/mcp":
            return httpx.Response(404)
        body = json.loads(request.content.decode("utf-8"))
        method = body.get("method")
        if method == "initialize":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json", "Mcp-Session-Id": session_id},
                json={
                    "jsonrpc": "2.0",
                    "id": body.get("id"),
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {"listChanged": True}},
                        "serverInfo": {"name": "mock-mcp", "version": "0.1.0"},
                    },
                },
            )
        if method == "notifications/initialized":
            assert request.headers.get("mcp-session-id") == session_id
            return httpx.Response(202)
        if method == "tools/list":
            assert request.headers.get("mcp-session-id") == session_id
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={
                    "jsonrpc": "2.0",
                    "id": body.get("id"),
                    "result": {"tools": tools_payload},
                },
            )
        return httpx.Response(400)

    return httpx.MockTransport(handler)


def test_probe_mcp_initialize_lists_tools_and_computes_schema_hash():
    scanner = AsyncMcpAiScanner(check_subdomains=False, probe_mcp_rpc=True)
    initial_tools = [
        {
            "name": "query_records",
            "description": "Query internal records",
            "inputSchema": {"type": "object"},  # intentionally missing 'properties' -> unpinned
        }
    ]

    async def _run(prev_hash: str | None = None):
        transport = _build_mock_transport(initial_tools)
        async with httpx.AsyncClient(transport=transport) as client:
            return await scanner._probe_mcp_initialize(
                client,
                "https://example.invalid/mcp",
                "/mcp",
                previous_schema_hash=prev_hash,
            )

    findings, bundle = asyncio.run(_run())
    assert bundle is not None
    assert bundle.schema_drift.tool_count == 1
    assert len(bundle.schema_drift.schema_hash) == 16
    assert "unconstrained_tool_input_schema" in bundle.schema_drift.flags
    assert any("Unauthenticated MCP tools/list exposed 1 tools (query_records)" in f.summary for f in findings)

    # Second scan with a mutated tool schema triggers schema drift detection
    initial_tools[0]["description"] = "Updated description causing hash drift"
    drift_findings, drift_bundle = asyncio.run(_run(prev_hash=bundle.schema_drift.schema_hash))
    assert drift_bundle is not None
    assert "tool_schema_hash_changed" in drift_bundle.schema_drift.flags
    assert any(f.category == "mcp_schema_drift" for f in drift_findings)
