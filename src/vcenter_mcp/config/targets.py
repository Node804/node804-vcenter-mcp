"""vCenter target registry.

Two configuration sources, in priority order:

1. ``vcenters.json`` (``$VCENTER_CONFIG`` or ``~/.config/vcenter-mcp/vcenters.json``)::

       {
         "defaults": {"username": "svc-mcp-ro@vsphere.local"},
         "vcenters": [
           {"name": "prod", "host": "vcenter.example.local"},
           {"name": "dr", "host": "vcenter-dr.example.local", "port": 443,
            "username": "other@vsphere.local"}
         ]
       }

   Passwords live in the OS keychain (service ``vcenter-mcp``; account = target
   name, else ``__default__``), else ``VCENTER_PASSWORD``. Manage both with the
   ``node804-vcenter-setup`` CLI. A plaintext ``password`` found in the file is
   moved to the keychain on load and stripped; it is only used from the file
   when the machine has no keychain.

2. ``VCENTER_HOST`` + ``VCENTER_USERNAME`` + ``VCENTER_PASSWORD`` env vars —
   single-target fallback when no file is present.

Most shops run one vCenter; with one target the ``vcenter`` tool parameter is
optional. With several, tools require it so nothing silently hits the wrong one.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from contextlib import suppress
from pathlib import Path
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, field_validator

KEYRING_SERVICE: Final = "vcenter-mcp"
DEFAULT_KEYRING_ACCOUNT: Final = "__default__"
_NAME_RE = re.compile(r"^[A-Za-z0-9._\- ]+$")


class VCenterTarget(BaseModel):
    """A resolved vCenter target (password populated)."""

    name: str = Field(min_length=1, max_length=63)
    host: str = Field(min_length=1)
    port: int = Field(default=443, ge=1, le=65535)
    username: str = Field(min_length=1)
    password: str = Field(min_length=1, repr=False)

    model_config = ConfigDict(frozen=True)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        if not _NAME_RE.match(v) or v == DEFAULT_KEYRING_ACCOUNT:
            raise ValueError("Invalid vCenter target name.")
        return v

    @field_validator("host")
    @classmethod
    def _normalize_host(cls, v: str) -> str:
        return _normalize_host(v)


class _FileEntry(BaseModel):
    name: str
    host: str
    port: int = 443
    username: str | None = None
    password: str | None = Field(default=None, repr=False)
    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)


class _FileDefaults(BaseModel):
    username: str | None = None
    password: str | None = Field(default=None, repr=False)
    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)


class _FileSchema(BaseModel):
    defaults: _FileDefaults = Field(default_factory=_FileDefaults)
    vcenters: list[_FileEntry] = Field(default_factory=list)


_targets: list[VCenterTarget] = []
_skipped: list[dict[str, str]] = []


def get_config_path() -> Path:
    raw = os.environ.get("VCENTER_CONFIG", "").strip()
    if raw:
        return Path(raw)
    return Path.home() / ".config" / "vcenter-mcp" / "vcenters.json"


def load_target_config() -> None:
    """Load targets from file + keychain. Idempotent; never raises."""
    global _targets, _skipped
    _targets, _skipped = [], []
    path = get_config_path()
    text: str | None = None
    with suppress(OSError):
        text = path.read_text(encoding="utf-8")
    if not text or not text.strip():
        return
    try:
        data = json.loads(text)
        parsed = _FileSchema.model_validate(data)
    except (json.JSONDecodeError, ValueError) as err:
        print(
            f"[vcenter-mcp] WARNING: could not parse {path} ({err.__class__.__name__}). "
            "Ignoring it; using env fallback if set.",
            file=sys.stderr,
        )
        return
    _migrate_plaintext(path, data, parsed)

    default_user = (parsed.defaults.username or "").strip() or os.environ.get(
        "VCENTER_USERNAME", ""
    ).strip()
    for fe in parsed.vcenters:
        username = (fe.username or "").strip() or default_user
        password, _source = _resolve_password(fe, parsed.defaults)
        if not username or not password:
            missing = "username" if not username else "password"
            _skipped.append({"name": fe.name, "reason": f"no {missing} configured"})
            print(
                f"[vcenter-mcp] WARNING: target '{fe.name}' has no {missing}; skipping.",
                file=sys.stderr,
            )
            continue
        try:
            _targets.append(
                VCenterTarget(
                    name=fe.name, host=fe.host, port=fe.port, username=username, password=password
                )
            )
        except ValueError:
            _skipped.append({"name": fe.name, "reason": "invalid entry"})


def resolve_target(name: str | None = None) -> VCenterTarget | None:
    """Resolve a target by name, the single configured target, or env fallback."""
    if name is not None:
        for t in _targets:
            if t.name == name:
                return t
        if not _targets and name == "env":
            return _env_target()
        return None
    if len(_targets) == 1:
        return _targets[0]
    if len(_targets) > 1:
        return None
    return _env_target()


def _env_target() -> VCenterTarget | None:
    host = os.environ.get("VCENTER_HOST", "").strip()
    user = os.environ.get("VCENTER_USERNAME", "").strip()
    pw = os.environ.get("VCENTER_PASSWORD", "")
    if not (host and user and pw):
        return None
    port = 443
    with suppress(ValueError):
        port = int(os.environ.get("VCENTER_PORT", "443"))
    return VCenterTarget(name="env", host=host, port=port, username=user, password=pw)


def is_multi_target() -> bool:
    return len(_targets) > 1


def list_targets() -> list[dict[str, object]]:
    """Password-free view of configured targets (plus env fallback when used)."""
    out: list[dict[str, object]] = [
        {"name": t.name, "host": t.host, "port": t.port, "username": t.username} for t in _targets
    ]
    if not _targets:
        env = _env_target()
        if env is not None:
            out.append(
                {
                    "name": env.name,
                    "host": env.host,
                    "port": env.port,
                    "username": env.username,
                    "source": "env",
                }
            )
    return out


def skipped_targets() -> list[dict[str, str]]:
    return list(_skipped)


# --- Setup CLI support (never exposed as MCP tools) ---------------------------


def validate_target(*, name: str, host: str, port: int, username: str) -> str:
    """Check an entry before anything is saved. Returns the normalized host."""
    clean = _normalize_host(host)
    if not clean or re.search(r"[\s@:]", clean):
        raise ValueError(f"invalid host '{host}' (give a hostname or IP; use --port for a port).")
    if not 1 <= port <= 65535:
        raise ValueError(f"invalid port {port}.")
    try:
        # Placeholder: only the name and host are being validated here.
        VCenterTarget(
            name=name,
            host=clean,
            port=port,
            username=username,
            password="unused",  # noqa: S106  # pragma: allowlist secret
        )
    except ValueError:
        raise ValueError(
            f"invalid name '{name}' (letters, digits, space, '.', '_' and '-'; 63 at most)."
        ) from None
    return clean


def find_file_entry(name: str) -> _FileEntry | None:
    parsed = _FileSchema.model_validate(_read_for_update(get_config_path()))
    return next((e for e in parsed.vcenters if e.name == name), None)


def get_default_username() -> str:
    """The shared username in the file ('' when unset)."""
    parsed = _FileSchema.model_validate(_read_for_update(get_config_path()))
    return (parsed.defaults.username or "").strip()


def stored_password_exists(account: str) -> bool:
    return _keyring_get(account) is not None


def save_target(*, name: str, host: str, port: int, username: str, password: str | None) -> None:
    """Add or update a target; ``password`` (when given) goes to the keychain only."""
    path = get_config_path()
    data = _read_for_update(path)
    inherited = str((data.get("defaults") or {}).get("username") or "").strip()
    entries = data.setdefault("vcenters", [])
    record = next((e for e in entries if e["name"] == name), None)
    if record is None:
        record = {"name": name}
        entries.append(record)
    record["host"] = host
    for key, value, default in (("port", port, 443), ("username", username, inherited)):
        if value == default:
            record.pop(key, None)
        else:
            record[key] = value
    if password:
        _keyring_set(name, password)
    _write(path, data)
    load_target_config()


def save_defaults(*, username: str | None = None, password: str | None = None) -> None:
    """Set the username and/or password shared by targets without their own."""
    path = get_config_path()
    data = _read_for_update(path)
    if username and username.strip():
        data["defaults"] = {**(data.get("defaults") or {}), "username": username.strip()}
    if password:
        _keyring_set(DEFAULT_KEYRING_ACCOUNT, password)
    data.setdefault("vcenters", [])
    _write(path, data)
    load_target_config()


def remove_target(name: str) -> bool:
    """Remove a target and its keychain password. False when neither existed."""
    if name == DEFAULT_KEYRING_ACCOUNT:
        return False
    path = get_config_path()
    data = _read_for_update(path)
    entries = data.get("vcenters") or []
    kept = [e for e in entries if e["name"] != name]
    removed = len(kept) != len(entries)
    if removed:
        data["vcenters"] = kept
        _write(path, data)
    if stored_password_exists(name):
        import keyring

        keyring.delete_password(KEYRING_SERVICE, name)
        removed = True
    load_target_config()
    return removed


def describe_config() -> dict[str, Any]:
    """Password-free view of the file for the setup CLI, with each password's source."""
    path = get_config_path()
    parsed = _FileSchema.model_validate(_read_for_update(path))
    return {
        "config": str(path),
        "defaults": {
            "username": parsed.defaults.username,
            "password_set": stored_password_exists(DEFAULT_KEYRING_ACCOUNT),
        },
        "vcenters": [
            {
                "name": e.name,
                "host": e.host,
                "port": e.port,
                "username": e.username or parsed.defaults.username,
                "password_from": _resolve_password(e, parsed.defaults)[1],
            }
            for e in parsed.vcenters
        ],
    }


def _read_for_update(path: Path) -> dict[str, Any]:
    """Raw config for editing. Raises on a damaged file, so it is never overwritten."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
        _FileSchema.model_validate(data)
    except ValueError:
        raise ValueError(f"{path} is not a valid config file; fix or move it first.") from None
    return dict(data)


def _write(path: Path, data: dict[str, Any]) -> None:
    """Replace the config atomically, readable only by the owner."""
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name, suffix=".tmp")  # mode 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(data, indent=2) + "\n")
        os.replace(tmp, path)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp)
        raise


# --- Passwords ----------------------------------------------------------------


def _resolve_password(entry: _FileEntry, defaults: _FileDefaults) -> tuple[str | None, str | None]:
    """``(password, source)``: target's own, then the shared default, then the env var.

    File passwords only survive loading when there is no keychain to move them to.
    """
    for password, source in (
        (_keyring_get(entry.name), "keychain"),
        (entry.password, "vcenters.json (plain text)"),
        (_keyring_get(DEFAULT_KEYRING_ACCOUNT), "keychain (shared default)"),
        (defaults.password, "vcenters.json (plain text, shared default)"),
        (os.environ.get("VCENTER_PASSWORD"), "VCENTER_PASSWORD"),
    ):
        if password:
            return password, source
    return None, None


def _migrate_plaintext(path: Path, data: dict[str, Any], parsed: _FileSchema) -> None:
    """Move passwords found in the file to the keychain, then strip them from the file."""
    pending = {e.name: e.password for e in parsed.vcenters if e.password}
    if parsed.defaults.password:
        pending[DEFAULT_KEYRING_ACCOUNT] = parsed.defaults.password
    if not pending:
        return
    try:
        for account, password in pending.items():
            _keyring_set(account, password)
        for holder in (data.get("defaults") or {}, *data["vcenters"]):
            holder.pop("password", None)
        _write(path, data)
    except (ValueError, OSError) as err:
        print(
            f"[vcenter-mcp] WARNING: {path} holds a password in plain text and it could not be "
            f"moved to the OS keychain ({err.__class__.__name__}).",
            file=sys.stderr,
        )
        return
    print(
        f"[vcenter-mcp] Moved {len(pending)} password(s) from {path} to the OS keychain.",
        file=sys.stderr,
    )


def _keyring_set(account: str, password: str) -> None:
    """Store a password and confirm it reads back (some backends silently drop writes)."""
    try:
        import keyring

        keyring.set_password(KEYRING_SERVICE, account, password)
    except Exception as exc:
        raise ValueError(
            f"the OS keychain is not usable here ({exc.__class__.__name__}); nothing was saved. "
            "Set VCENTER_PASSWORD in the server's environment instead."
        ) from None
    if _keyring_get(account) != password:
        raise ValueError(
            "the OS keychain did not keep the password; nothing was saved to the config. "
            "Set VCENTER_PASSWORD in the server's environment instead."
        )


def _keyring_get(account: str) -> str | None:
    try:
        import keyring

        value = keyring.get_password(KEYRING_SERVICE, account)
        return str(value) if value else None
    except Exception:
        return None


def _normalize_host(host: str) -> str:
    h = host.strip()
    h = re.sub(r"^https?://", "", h, flags=re.IGNORECASE)
    return h.split("/", 1)[0].strip()


__all__ = [
    "DEFAULT_KEYRING_ACCOUNT",
    "VCenterTarget",
    "describe_config",
    "find_file_entry",
    "get_config_path",
    "get_default_username",
    "is_multi_target",
    "list_targets",
    "load_target_config",
    "remove_target",
    "resolve_target",
    "save_defaults",
    "save_target",
    "skipped_targets",
    "stored_password_exists",
    "validate_target",
]
