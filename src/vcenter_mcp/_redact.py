"""Secret-redaction helpers for error messages and log lines.

vCenter secrets that can leak into exception text:
  - the REST session token (``vmware-api-session-id`` header),
  - the SOAP session cookie (``vmware_soap_session=...``),
  - Basic-auth headers on the REST login call,
  - stray ``password=`` assignments.
"""

from __future__ import annotations

import re
from typing import Final

REDACTED: Final = "***REDACTED***"

_PATTERNS: Final = (
    re.compile(
        r"(?P<name>vmware-api-session-id)(?P<sep>['\"]?\s*[:=]\s*['\"]?)(?P<val>[A-Za-z0-9+/=_\-]{8,})",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?P<name>vmware_soap_session)(?P<sep>\s*=\s*\"?)(?P<val>[A-Za-z0-9+/=_\-]{8,})",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?P<name>authorization)(?P<sep>['\"]?\s*[:=]\s*['\"]?(?:basic|bearer)\s+)(?P<val>[A-Za-z0-9+/=._\-]{4,})",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?P<name>password|pwd)(?P<sep>['\"]?\s*[:=]\s*['\"]?)(?P<val>[^\s'\"<>&,]+)",
        re.IGNORECASE,
    ),
)


def redact_secrets(text: str) -> str:
    """Strip session tokens, auth headers and passwords from a string."""
    if not text:
        return text
    for pattern in _PATTERNS:
        text = pattern.sub(lambda m: f"{m.group('name')}{m.group('sep')}{REDACTED}", text)
    return text


def redact_exception(exc: BaseException) -> str:
    """Render an exception as a redacted string; falls back to the class name.

    pyVmomi faults often carry the useful text in ``msg`` rather than ``str()``.
    """
    text = str(exc)
    msg = getattr(exc, "msg", None)
    if isinstance(msg, str) and msg and msg not in text:
        text = f"{text} {msg}".strip()
    return redact_secrets(text) or exc.__class__.__name__


__all__ = ["REDACTED", "redact_exception", "redact_secrets"]
