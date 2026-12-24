"""Shared fakes: a property collector that pages, and a minimal service instance."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import keyring
import pytest
from pyVmomi import vim

from vcenter_mcp.config import targets


class FakePC:
    """Fake PropertyCollector serving pre-built ObjectContent pages."""

    def __init__(self, pages: list[list[Any]]) -> None:
        self.pages = pages
        self.calls: list[str] = []

    def _page(self, i: int) -> Any:
        token = str(i + 1) if i + 1 < len(self.pages) else None
        return SimpleNamespace(objects=self.pages[i], token=token)

    def RetrievePropertiesEx(self, specs: Any, options: Any) -> Any:
        self.calls.append("retrieve")
        return self._page(0) if self.pages else None

    def ContinueRetrievePropertiesEx(self, token: str) -> Any:
        self.calls.append(f"continue:{token}")
        return self._page(int(token))


DESTROYED: list[str] = []


class FakeView(vim.view.ContainerView):  # type: ignore[misc, name-defined]
    """Real ContainerView type (pyVmomi type-checks ObjectSpec.obj) with a local Destroy."""

    def Destroy(self) -> None:
        DESTROYED.append(self._moId)

    @property
    def destroyed(self) -> bool:
        return self._moId in DESTROYED


def obj_content(
    obj: Any, props: dict[str, Any], missing: list[tuple[str, Any]] | None = None
) -> Any:
    return SimpleNamespace(
        obj=obj,
        propSet=[SimpleNamespace(name=k, val=v) for k, v in props.items()],
        missingSet=[SimpleNamespace(path=p, fault=f) for p, f in (missing or [])],
    )


def fake_si(pages: list[list[Any]]) -> tuple[Any, FakePC, FakeView]:
    pc = FakePC(pages)
    view = FakeView(f"session[test]view-{len(DESTROYED) + id(pages)}")
    content = SimpleNamespace(
        propertyCollector=pc,
        rootFolder=object(),
        viewManager=SimpleNamespace(CreateContainerView=lambda **kw: view),
    )
    return SimpleNamespace(content=content), pc, view


@pytest.fixture
def keychain() -> dict[tuple[str, str], str]:
    """In-memory OS keychain, so no test can touch the real one."""
    return {}


@pytest.fixture(autouse=True)
def _clean_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, keychain: dict[tuple[str, str], str]
) -> None:
    for var in ("VCENTER_HOST", "VCENTER_USERNAME", "VCENTER_PASSWORD", "VCENTER_PORT"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("VCENTER_CONFIG", str(tmp_path / "missing.json"))
    monkeypatch.setattr(keyring, "get_password", lambda s, a: keychain.get((s, a)))
    monkeypatch.setattr(keyring, "set_password", lambda s, a, p: keychain.update({(s, a): p}))
    monkeypatch.setattr(keyring, "delete_password", lambda s, a: keychain.pop((s, a)))
    targets.load_target_config()
