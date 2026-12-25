"""Generic property reads: path checks and conversion to plain, secret-free data.

Some vSphere properties hold credentials: guestinfo and vApp properties on VMs, CHAP
secrets on iSCSI adapters, host options. They are withheld by name at any depth, so
asking for a parent such as ``config`` does not expose them.
"""

from __future__ import annotations

import re
from datetime import datetime
from enum import Enum
from typing import Any

from pyVmomi import vmodl

from .._redact import REDACTED, redact_secrets
from .collect import iso, moref

MAX_DEPTH = 8
MAX_ITEMS = 100
MAX_NODES = 2000
MAX_TEXT = 1000

PATH = re.compile(r"^[A-Za-z]\w*(\.[A-Za-z]\w*)*$")
SENSITIVE = re.compile(
    r"extraconfig|vapp|ovfenvironment|passw|pwd|passphrase|secret|chap|credential|token"
    r"|privatekey|cryptokey|cookie|session|community|ticket|snmp|guestinfo",
    re.IGNORECASE,
)


# The login part of a URL, between "//" and "@". Greedy up to the last "@", because an
# unescaped password may itself contain "@" or "/".
_URL_LOGIN = re.compile(r"://\S*@")
# Custom attributes: free text whose name is only known elsewhere, as a numeric key.
_CUSTOM = re.compile(r"^(customValue|value)$", re.IGNORECASE)


def check_path(obj_type: Any, path: str) -> str | None:
    """Why ``path`` may not be read, or None."""
    if not PATH.match(path):
        return f"'{path}' is not a property path (use names joined by dots)."
    if any(SENSITIVE.search(part) for part in path.split(".")):
        return f"'{path}' can hold credentials, so this server does not read it."
    if any(_CUSTOM.match(part) for part in path.split(".")):
        return f"'{path}' holds custom attributes. For a VM, use get_vm_details, which names them."
    known = {p.name for p in obj_type._GetPropertyList()}
    if path.split(".")[0] not in known:
        return f"'{path}' is not a property here. Top-level properties: {', '.join(sorted(known))}."
    return None


_NOT_SCALAR = object()


class _Converter:
    """One conversion: walks the value, collecting what was withheld or cut short."""

    def __init__(self) -> None:
        self.withheld: list[str] = []
        self.truncated = False
        self._nodes = 0

    def _scalar(self, v: Any) -> Any:
        if v is None or isinstance(v, (bool, int, float)):
            return v
        if isinstance(v, datetime):
            return iso(v)
        if isinstance(v, (bytes, bytearray)):
            return f"<{len(v)} bytes>"
        if isinstance(v, (str, Enum)):
            # Mask before cutting: a cut could remove the "@" that marks a login.
            text = _URL_LOGIN.sub(f"://{REDACTED}@", redact_secrets(str(v)))
            if len(text) > MAX_TEXT:
                self.truncated = True
                return text[:MAX_TEXT] + "…"
            return text
        if (ref := moref(v)) is not None:
            return {"moref": ref, "type": type(v).__name__.rsplit(".", 1)[-1]}
        return _NOT_SCALAR

    def convert(self, v: Any, at: str, depth: int = 0) -> Any:
        self._nodes += 1
        scalar = self._scalar(v)
        if scalar is not _NOT_SCALAR:
            return scalar
        if self._nodes > MAX_NODES or depth > MAX_DEPTH:
            self.truncated = True
            return "<truncated>"
        if isinstance(v, (list, tuple)):
            self.truncated |= len(v) > MAX_ITEMS
            return [self.convert(item, at, depth + 1) for item in v[:MAX_ITEMS]]
        if isinstance(v, vmodl.DynamicData):
            return self._fields(v, at, depth)
        return f"<{type(v).__name__}>"

    @staticmethod
    def _hidden(name: str) -> bool:
        return bool(SENSITIVE.search(name)) or name == "customValue"

    def _fields(self, v: Any, at: str, depth: int) -> dict[str, Any]:
        out: dict[str, Any] = {}
        # Option lists name the setting in ``key``, e.g. key="Some.Password".
        option = getattr(v, "key", None) if hasattr(v, "value") else None
        hide_value = isinstance(option, str) and SENSITIVE.search(option)
        for prop in v._GetPropertyList():
            child = getattr(v, prop.name, None)
            if child is None or (isinstance(child, list) and not child):
                continue
            where = f"{at}.{prop.name}"
            if self._hidden(prop.name) or (prop.name == "value" and hide_value):
                self.withheld.append(f"{where} ({option})" if hide_value else where)
                continue
            out[prop.name] = self.convert(child, where, depth + 1)
        return out


def to_plain(value: Any, path: str) -> tuple[Any, list[str], bool]:
    """JSON-safe copy of a pyVmomi value, the paths withheld, and whether it was cut short."""
    converter = _Converter()
    plain = converter.convert(value, path)
    return plain, converter.withheld, converter.truncated


__all__ = ["check_path", "to_plain"]
