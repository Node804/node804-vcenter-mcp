"""Run every repo check, report-only. Exit non-zero if any check fails.

    python scripts/check.py

Runs, in order: ruff lint (with security rules and complexity limits), ruff
format check, mypy (strict), pytest, a secret scan, a dependency vulnerability
audit, duplicate code, installed dependencies and size limits. The audit
needs internet access and fails without it (it may reuse PyPI answers up to 15
minutes old). Nothing is rewritten; to fix lint/format issues run ``ruff check --fix .`` then
``ruff format .`` and re-run this script. All checks run even after a failure,
so one run shows every problem. pytest exits non-zero (code 5) when it
collects no tests, so an empty test discovery fails the run.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

CHECKS: list[tuple[str, list[str]]] = [
    ("lint", ["ruff", "check", "."]),
    ("format", ["ruff", "format", "--check", "."]),
    ("types", ["mypy", "src"]),
    ("tests", ["pytest", "-v", "-ra", "-m", "not integration"]),
    # --no-verify: never send a suspected secret to an outside service to test it.
    ("secrets", ["detect_secrets.pre_commit_hook", "--no-verify"]),
    # Audits what is installed. This package itself is skipped (it is editable).
    ("audit", ["pip_audit", "--skip-editable", "--progress-spinner", "off"]),
    ("copies", ["pylint", "src/vcenter_mcp"]),  # duplicate code only, see pyproject.toml
    ("deps", ["pip", "check"]),  # catches a dependency missing from the lock file
]

# Printed on every run, so a green result is not read as covering these.
NOT_COVERED = "secrets in git history, a live vCenter"

MAX_LINES = 500  # per Python file in src/, so a file can be read in one go
MAX_INSTRUCTION_LINES = 200  # AGENTS.md: agents load all of it every time


def repo_files() -> list[str]:
    """Tracked and new files, without ignored ones. Raises if git cannot list them."""
    out = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],  # noqa: S607
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    ).stdout
    files = [f for f in out.split("\0") if f and (ROOT / f).is_file()]
    if not files:
        raise RuntimeError("git listed no files to scan for secrets")
    return files


def check_file_sizes() -> int:
    """Return 1 if a source file or AGENTS.md is over its limit (or none were found)."""
    files = sorted((ROOT / "src").rglob("*.py"))
    limits = dict.fromkeys(files, MAX_LINES) | {ROOT / "AGENTS.md": MAX_INSTRUCTION_LINES}
    failed = not files
    for path, limit in limits.items():
        lines = len(path.read_text(encoding="utf-8").splitlines())
        if lines > limit:
            failed = True
            name = path.relative_to(ROOT).as_posix()
            print(f"{name}: {lines} lines (limit {limit}). Split it by responsibility.")
    print(f"checked {len(files)} source files and AGENTS.md")
    return 1 if failed else 0


def main() -> int:
    results: list[tuple[str, int, float]] = []
    for name, args in CHECKS:
        print(f"\n=== {name}: {' '.join(args)}", flush=True)
        started = time.monotonic()
        try:
            extra = repo_files() if name == "secrets" else []
            command = [sys.executable, "-m", *args, *extra]
            code = subprocess.call(command, cwd=ROOT)  # noqa: S603 (fixed commands)
        except (OSError, RuntimeError, subprocess.CalledProcessError) as err:
            print(f"could not run: {err}")
            code = 1
        results.append((name, code, time.monotonic() - started))

    print(f"\n=== size: src files {MAX_LINES}, AGENTS.md {MAX_INSTRUCTION_LINES} lines", flush=True)
    started = time.monotonic()
    results.append(("size", check_file_sizes(), time.monotonic() - started))

    print("\n=== summary")
    for name, code, seconds in results:
        print(f"  {'PASS' if code == 0 else 'FAIL'}  {name:<7} exit={code}  {seconds:.1f}s")
    print(f"  NOT COVERED: {NOT_COVERED}")
    failed = [name for name, code, _ in results if code != 0]
    if failed:
        print(f"\nFAILED: {', '.join(failed)}")
        return 1
    print("\nAll configured checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
