"""Workflow-shaped, read-first MCP server for VMware vCenter / vSphere.

Design (see README / the vCenter MCP research report):
  1. Composite, problems-first tools (health rollup, snapshot audit) instead of
     one tool per API call.
  2. Explicit uncertainty: partial results, permission gaps, event retention and
     unverified endpoints are flagged, never read as "nothing there".
  3. Default-deny RBAC and verify-by-default TLS via node804-mcp-toolkit.
"""

from __future__ import annotations

__version__ = "0.2.0"
