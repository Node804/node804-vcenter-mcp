from __future__ import annotations

import json
from pathlib import Path

import pytest

from vcenter_mcp._redact import REDACTED, redact_secrets
from vcenter_mcp.config import targets


def test_env_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    assert targets.resolve_target() is None
    monkeypatch.setenv("VCENTER_HOST", "https://vc.lab.local/ui")
    monkeypatch.setenv("VCENTER_USERNAME", "ro@vsphere.local")
    monkeypatch.setenv("VCENTER_PASSWORD", "pw")
    t = targets.resolve_target()
    assert t is not None and t.name == "env" and t.host == "vc.lab.local" and t.port == 443
    assert "pw" not in repr(t)
    assert targets.list_targets()[0]["source"] == "env"


def test_file_with_keyring_and_multi(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cfg = tmp_path / "vcenters.json"
    cfg.write_text(
        json.dumps(
            {
                "defaults": {"username": "ro@vsphere.local"},
                "vcenters": [
                    {"name": "prod", "host": "vc1"},
                    {"name": "dr", "host": "vc2", "username": "other@vsphere.local"},
                    {"name": "nopw", "host": "vc3"},
                ],
            }
        )
    )
    monkeypatch.setenv("VCENTER_CONFIG", str(cfg))
    secrets = {"prod": "p1"}  # no __default__ keychain entry -> dr falls back to VCENTER_PASSWORD
    monkeypatch.setattr(targets, "_keyring_get", lambda a: secrets.get(a))
    monkeypatch.setenv("VCENTER_PASSWORD", "envpw")
    targets.load_target_config()
    assert targets.is_multi_target()
    assert targets.resolve_target() is None  # ambiguous: must name one
    prod = targets.resolve_target("prod")
    dr = targets.resolve_target("dr")
    assert prod is not None and prod.password == "p1"  # pragma: allowlist secret
    assert dr is not None and dr.username == "other@vsphere.local"
    assert dr.password == "envpw"  # pragma: allowlist secret
    assert all("password" not in t for t in targets.list_targets())


def test_missing_password_skipped(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cfg = tmp_path / "vcenters.json"
    cfg.write_text(json.dumps({"vcenters": [{"name": "prod", "host": "vc1", "username": "u"}]}))
    monkeypatch.setenv("VCENTER_CONFIG", str(cfg))
    targets.load_target_config()
    assert targets.resolve_target("prod") is None
    assert targets.skipped_targets() == [{"name": "prod", "reason": "no password configured"}]


def test_malformed_file_does_not_crash(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cfg = tmp_path / "vcenters.json"
    cfg.write_text("{not json")
    monkeypatch.setenv("VCENTER_CONFIG", str(cfg))
    targets.load_target_config()
    assert targets.list_targets() == []


@pytest.mark.parametrize(
    "text",
    [
        "header vmware-api-session-id: abcdef1234567890",
        'cookie vmware_soap_session="52a1b2c3d4e5f6a7b8"',  # pragma: allowlist secret
        "Authorization: Basic dXNlcjpwYXNz",
        "login password=hunter2 failed",
    ],
)
def test_redact(text: str) -> None:
    out = redact_secrets(text)
    assert REDACTED in out
    for secret in (
        "abcdef1234567890",  # pragma: allowlist secret
        "52a1b2c3d4e5f6a7b8",  # pragma: allowlist secret
        "dXNlcjpwYXNz",
        "hunter2",
    ):
        assert secret not in out
