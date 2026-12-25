"""Setup CLI: targets go to vcenters.json, passwords only ever to the OS keychain."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import keyring
import pytest
from keyring.errors import NoKeyringError

from vcenter_mcp import setup
from vcenter_mcp.client import VCenterError
from vcenter_mcp.config import targets

SVC = "vcenter-mcp"
Keychain = dict[tuple[str, str], str]


@pytest.fixture
def cfg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    path = tmp_path / "conf" / "vcenters.json"
    monkeypatch.setenv("VCENTER_CONFIG", str(path))
    return path


def _type(monkeypatch: pytest.MonkeyPatch, *answers: str) -> list[str]:
    """Queue password prompts; an unexpected extra prompt fails the test."""
    queue, prompts = list(answers), []

    def fake(prompt: str = "") -> str:
        prompts.append(prompt)
        return queue.pop(0)

    monkeypatch.setattr(setup.getpass, "getpass", fake)
    return prompts


def _no_keychain(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_a: Any) -> Any:
        raise NoKeyringError("no backend")

    for fn in ("get_password", "set_password", "delete_password"):
        monkeypatch.setattr(keyring, fn, fail)


def test_add_stores_password_in_keychain_only(
    cfg: Path, keychain: Keychain, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    _type(monkeypatch, "s3cret!")
    assert setup.main(["add", "prod", "https://vc1.test/ui", "--username", "ro@v.local"]) == 0
    assert keychain == {(SVC, "prod"): "s3cret!"}
    assert json.loads(cfg.read_text())["vcenters"] == [
        {"name": "prod", "host": "vc1.test", "username": "ro@v.local"}
    ]
    out = capsys.readouterr()
    assert "s3cret!" not in cfg.read_text() + out.out + out.err
    target = targets.resolve_target("prod")
    assert target is not None and target.password == "s3cret!"  # pragma: allowlist secret


def test_shared_defaults_need_no_prompt_per_target(
    cfg: Path, keychain: Keychain, monkeypatch: pytest.MonkeyPatch
) -> None:
    _type(monkeypatch, "shared")
    assert setup.main(["defaults", "--username", "ro@v.local", "--password"]) == 0
    assert setup.main(["add", "prod", "vc1.test"]) == 0
    assert setup.main(["add", "dr", "vc2.test", "--port", "8443"]) == 0
    assert keychain == {(SVC, "__default__"): "shared"}
    dr = targets.resolve_target("dr")
    assert dr is not None and (dr.username, dr.password, dr.port) == ("ro@v.local", "shared", 8443)


def test_a_different_username_never_inherits_the_shared_password(
    cfg: Path, keychain: Keychain, monkeypatch: pytest.MonkeyPatch
) -> None:
    prompts = _type(monkeypatch, "shared", "own")
    setup.main(["defaults", "--username", "ro@v.local", "--password"])
    assert setup.main(["add", "dr", "vc2.test", "--username", "other@v.local"]) == 0
    assert len(prompts) == 2 and keychain[(SVC, "dr")] == "own"


def test_update_keeps_or_replaces_the_stored_password(
    cfg: Path, keychain: Keychain, monkeypatch: pytest.MonkeyPatch
) -> None:
    _type(monkeypatch, "one", "two")
    setup.main(["add", "prod", "vc1.test", "--username", "u"])
    assert setup.main(["add", "prod", "vc9.test", "--username", "u"]) == 0
    assert keychain[(SVC, "prod")] == "one"
    assert setup.main(["add", "prod", "vc9.test", "--username", "u", "--password"]) == 0
    assert keychain[(SVC, "prod")] == "two"
    assert [e["host"] for e in json.loads(cfg.read_text())["vcenters"]] == ["vc9.test"]


@pytest.mark.parametrize(
    "argv",
    [
        ["add", "bad/name", "vc1.test", "--username", "u"],
        ["add", "__default__", "vc1.test", "--username", "u"],
        ["add", "prod", "vc1.test:8443", "--username", "u"],
        ["add", "prod", "vc1.test", "--username", "u", "--port", "70000"],
        ["add", "prod", "vc1.test"],
        ["defaults"],
    ],
)
def test_bad_input_changes_nothing(
    cfg: Path, keychain: Keychain, monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    _type(monkeypatch)
    assert setup.main(argv) == 2
    assert not cfg.exists() and not keychain


def test_blank_password_is_refused(
    cfg: Path, keychain: Keychain, monkeypatch: pytest.MonkeyPatch
) -> None:
    _type(monkeypatch, "")
    assert setup.main(["add", "prod", "vc1.test", "--username", "u"]) == 2
    assert not cfg.exists() and not keychain


def test_without_a_keychain_nothing_is_written_in_plaintext(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    _no_keychain(monkeypatch)
    _type(monkeypatch, "s3cret!")
    assert setup.main(["add", "prod", "vc1.test", "--username", "u"]) == 2
    assert not cfg.exists() and "VCENTER_PASSWORD" in capsys.readouterr().err


def test_a_keychain_that_drops_writes_is_an_error(
    cfg: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(keyring, "set_password", lambda s, a, p: None)
    _type(monkeypatch, "s3cret!")
    assert setup.main(["add", "prod", "vc1.test", "--username", "u"]) == 2
    assert not cfg.exists()


@pytest.mark.parametrize("text", ["{not json", "[]", '{"vcenters": {}}'])
def test_unreadable_config_is_never_overwritten(
    cfg: Path, keychain: Keychain, monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    cfg.parent.mkdir()
    cfg.write_text(text)
    _type(monkeypatch, "pw")
    assert setup.main(["add", "prod", "vc1.test", "--username", "u"]) == 2
    assert setup.main(["remove", "prod"]) == 2
    assert cfg.read_text() == text and not keychain


def test_remove_deletes_target_and_password(
    cfg: Path, keychain: Keychain, monkeypatch: pytest.MonkeyPatch
) -> None:
    _type(monkeypatch, "a", "b")
    setup.main(["add", "prod", "vc1.test", "--username", "u"])
    setup.main(["add", "dr", "vc2.test", "--username", "u"])
    assert setup.main(["remove", "prod"]) == 0
    assert keychain == {(SVC, "dr"): "b"}
    assert [e["name"] for e in json.loads(cfg.read_text())["vcenters"]] == ["dr"]
    assert setup.main(["remove", "prod"]) == 1


def test_list_reports_sources_not_passwords(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    _type(monkeypatch, "shared-pw", "own-pw")
    setup.main(["defaults", "--username", "ro", "--password"])
    setup.main(["add", "prod", "vc1.test"])
    setup.main(["add", "dr", "vc2.test", "--username", "x"])
    capsys.readouterr()
    assert setup.main(["list"]) == 0
    text = capsys.readouterr().out
    assert "shared-pw" not in text and "own-pw" not in text
    listed = {t["name"]: t["password_from"] for t in json.loads(text)["vcenters"]}
    assert listed == {"prod": "keychain (shared default)", "dr": "keychain"}


def _plaintext(cfg: Path) -> None:
    cfg.parent.mkdir()
    cfg.write_text(
        json.dumps(
            {
                "note": "kept",
                "defaults": {"username": "u", "password": "shared"},  # pragma: allowlist secret
                "vcenters": [
                    {
                        "name": "prod",
                        "host": "vc1",
                        "password": "own",  # pragma: allowlist secret
                        "site": "kept",
                    },
                    {"name": "dr", "host": "vc2"},
                ],
            }
        )
    )


def test_plaintext_passwords_move_to_the_keychain(cfg: Path, keychain: Keychain) -> None:
    _plaintext(cfg)
    targets.load_target_config()
    assert keychain == {(SVC, "prod"): "own", (SVC, "__default__"): "shared"}
    data = json.loads(cfg.read_text())
    assert data == {
        "note": "kept",
        "defaults": {"username": "u"},
        "vcenters": [
            {"name": "prod", "host": "vc1", "site": "kept"},
            {"name": "dr", "host": "vc2"},
        ],
    }
    dr = targets.resolve_target("dr")
    assert dr is not None and dr.password == "shared"  # pragma: allowlist secret


def test_plaintext_still_works_when_there_is_no_keychain(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    _plaintext(cfg)
    before = cfg.read_text()
    _no_keychain(monkeypatch)
    targets.load_target_config()
    prod, dr = targets.resolve_target("prod"), targets.resolve_target("dr")
    assert prod is not None and prod.password == "own"  # pragma: allowlist secret
    assert dr is not None and dr.password == "shared"  # pragma: allowlist secret
    err = capsys.readouterr().err
    assert cfg.read_text() == before and "plain text" in err and "own" not in err


class _Client:
    def __init__(self, ok: bool) -> None:
        self.ok, self.closed = ok, False
        self.target = targets.VCenterTarget(name="prod", host="vc1", username="u", password="pw")

    def soap(self, fn: Any) -> Any:
        if not self.ok:
            raise VCenterError("vCenter rejected the credentials (InvalidLogin).", kind="auth")
        return {"visible": {"hosts": 1, "vms": 2}}

    def rest_get(self, path: str) -> Any:
        return {"version": "8.0.3"}

    def close(self) -> None:
        self.closed = True


@pytest.mark.parametrize(("ok", "code"), [(True, 0), (False, 1)])
def test_connection_test_exit_code(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any, ok: bool, code: int
) -> None:
    client = _Client(ok)
    monkeypatch.setattr(setup, "get_client", lambda name, *, tls: client)
    assert setup.main(["test", "prod"]) == code
    assert client.closed and json.loads(capsys.readouterr().out)["reachable"] is ok


def test_connection_test_without_a_target(cfg: Path) -> None:
    assert setup.main(["test", "nope"]) == 1
