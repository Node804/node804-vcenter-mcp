"""Set up a fresh clone and prove the server starts. Safe to rerun.

    py -3.13 scripts/bootstrap.py        # Windows
    python3.13 scripts/bootstrap.py      # macOS / Linux

Creates ``.venv``, installs the locked, hash-checked dependencies and this
package, then starts the server and calls it once over stdio. No vCenter or
credentials are needed.
"""

from __future__ import annotations

import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENV = ROOT / ".venv"
PYTHON = VENV / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")

STEPS: list[list[str]] = [
    ["pip", "install", "-q", "--require-hashes", "-r", "requirements-dev.lock"],
    # Everything it needs is locked above, so nothing else may be downloaded here.
    ["pip", "install", "-q", "--no-deps", "--no-build-isolation", "-e", "."],
    ["pytest", "-q", "tests/test_end_to_end.py"],
]


def main() -> int:
    if sys.version_info < (3, 13):  # noqa: UP036 (run before anything is installed)
        print("Python 3.13 or newer is required.", file=sys.stderr)
        return 1
    if not PYTHON.exists():
        print(f"Creating {VENV}", flush=True)
        venv.create(VENV, with_pip=True)
    for args in STEPS:
        print(f"\n=== {' '.join(args)}", flush=True)
        code = subprocess.call([str(PYTHON), "-m", *args], cwd=ROOT)  # noqa: S603 (fixed commands)
        if code != 0:
            print(f"\nFAILED: {' '.join(args)}")
            return code
    print(f"\nReady. Run the full check with: {PYTHON.relative_to(ROOT)} scripts/check.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
