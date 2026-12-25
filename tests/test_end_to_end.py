"""End to end: start the real server process and talk to it as an MCP client."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from .test_server import EXPECTED_TOOLS


async def _session(env: dict[str, str]) -> dict[str, Any]:
    params = StdioServerParameters(command=sys.executable, args=["-m", "vcenter_mcp"], env=env)
    out: dict[str, Any] = {}
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        out["tools"] = {t.name for t in (await session.list_tools()).tools}
        for name in ("server_status", "get_health_summary"):
            result = await session.call_tool(name, {})
            out[name] = json.loads(result.content[0].text)  # type: ignore[union-attr]
    return out


async def _hang_up(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    writer.close()


async def test_server_over_stdio_with_a_failing_vcenter(tmp_path: Path) -> None:
    # Accepts and hangs up at once: a dead port would be slow to fail on Windows.
    listener = await asyncio.start_server(_hang_up, "127.0.0.1", 0)
    audit = tmp_path / "audit.jsonl"
    env = {k: v for k, v in os.environ.items() if not k.startswith("VCENTER_")} | {
        "VCENTER_CONFIG": str(tmp_path / "missing.json"),
        "VCENTER_HOST": "127.0.0.1",
        "VCENTER_PORT": str(listener.sockets[0].getsockname()[1]),
        "VCENTER_USERNAME": "test-user",
        "VCENTER_PASSWORD": "not-a-real-password",  # pragma: allowlist secret
        "VCENTER_API_TIMEOUT": "2",
        "VCENTER_AUDIT_LOG": str(audit),
    }
    async with listener:
        out = await asyncio.wait_for(_session(env), timeout=60)

    assert out["tools"] == EXPECTED_TOOLS
    assert out["server_status"]["writes_available"] is False
    # A vCenter that cannot be read must never look healthy.
    health = out["get_health_summary"]
    assert health.get("status") != "healthy"
    assert "error" in health or health["checks_failed"]
    # The password appears in no reply and not in the audit log.
    assert "not-a-real-password" not in json.dumps(out, default=str) + audit.read_text()
