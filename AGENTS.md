# node804-vcenter (vcenter-mcp): agent instructions

Read-only MCP server for VMware vCenter / vSphere, built on pyVmomi (SOAP), the
vSphere REST API and `node804-mcp-toolkit`. Admins and AI assistants use it to
answer "is vSphere healthy?" and to trace snapshot, datastore, host and
certificate problems. The worst failures are reporting a failed or blocked
check as healthy, and leaking a password.

## Check

```powershell
py -3.13 -m venv .venv                               # fresh clone
.venv\Scripts\python -m pip install -e ".[dev]"      # safe to rerun
.venv\Scripts\python scripts/check.py                # everything CI runs; green before a task is done
.venv\Scripts\python -m pytest tests/test_health.py -q   # one test file
.venv\Scripts\node804-vcenter                        # run the server (stdio)
```

`scripts/check.py` runs ruff lint, ruff format check, mypy (strict) and pytest.
It runs every check even after one fails, rewrites nothing, and exits non-zero
if any failed. CI (`.github/workflows/ci.yml`) runs the same command on Python
3.13 and 3.14. To fix lint and format: `ruff check --fix .`, then
`ruff format .`, then re-run. It does not cover dependency vulnerabilities,
secret scanning, complexity limits or a live vCenter.

Pushing a `v*` tag that matches `__version__` publishes to PyPI
(`.github/workflows/publish.yml`). PyPI files can't be replaced, so only tag when
the owner asks.

Tests mock vCenter and the OS keychain; none need a live server. The manual
live steps are in the README under "Verify on a real vCenter".

## Layout (`src/vcenter_mcp/`)

| File | Purpose |
|---|---|
| `server.py` | `SERVER_INSTRUCTIONS`, tool registration, `main()` |
| `client.py` | `VCenterClient`: one SOAP + one REST session per vCenter, re-login, reconnect, backoff; `VCenterError(kind)` |
| `config/targets.py` | `vcenters.json` + keychain (`vcenter-mcp` service) + env fallback; writers used only by the setup CLI |
| `setup.py` | `node804-vcenter-setup`: operator CLI for vCenters and passwords. Never exposed as MCP tools |
| `_redact.py` | Scrubs session tokens, auth headers and passwords from error text |
| `thresholds.py` | Health thresholds with their sources; `VCENTER_TH_*` overrides |
| `tools/_common.py` | `ToolContext`, `soap_call()`, `client_call()`, `shape_rows()`, `partial_note()` |
| `tools/status.py` · `health.py` · `inventory.py` · `history.py` | Tools by area |
| `vsphere/collect.py` | Bulk paged property reads; `Retrieved` records what was withheld |
| `vsphere/health.py` | Pure analyzers: rows in, problems out |
| `vsphere/*.py` (others) | Reads and row builders by area |

Tool modules fetch, call the `vsphere/` code and shape the output. Keep health
rules in the pure analyzers, where they are tested without a vCenter.

## Rules

- Every tool is `Mode.READ`. Adding a tool that changes vCenter needs the
  owner's agreement first.
- Failures are dicts with `error` (plus `error_kind` for vCenter errors). Never
  return an empty list for a failure.
- Withheld data is `partial` (`partial_note()`); something that could not be
  read is `unavailable`. `get_health_summary` is `incomplete`, never `healthy`,
  when a check failed or data is partial, unavailable or not visible.
- Read inventory in bulk through `collect.retrieve` with only the properties
  needed. Destroy views and collectors after use.
- pyVmomi and httpx calls block: run them through `soap_call`, `client_call` or
  `run_blocking`.
- Rows keep `name` and `moref`. Names are not unique; an ambiguous name returns
  candidates, never a guess. Times are UTC.
- Free text people can edit (annotations, snapshot descriptions, event
  messages) goes under `*_untrusted` keys.
- Every problem names its rule. Thresholds live in `thresholds.py`.
- Never log or return a password or session token. Route error text through
  `_redact`.
- Formatting and lint follow `pyproject.toml` (ruff, line length 100). Don't
  reformat files the task doesn't touch.

## Adding a tool

1. Write it inside the module's `register_*_tools(ctx)` with
   `@ctx.gate.tool(ctx.mcp, required=Mode.READ)`.
2. Add it to `EXPECTED_TOOLS` in `tests/test_server.py`. Test the normal result,
   a vCenter error and missing permissions.
3. Update the README tool table and
   `skills/vsphere-engineer/references/tool-map.md`.

## Working here

- Current behaviour is described in the README. Check it against the code and
  tests, and update it with the change.
- Before a behaviour change, agree 1–2 acceptance criteria for a small fix, or
  write them out for anything larger. Write the tests, see them fail, then
  implement.
- Work on a branch. Never commit, push, tag or publish unless asked in chat. A
  green check is not approval.
- Never skip, weaken or delete a failing test to get green. If a test looks
  wrong, ask.
- Never put a real password in a test, a fixture, a log or chat. Tests use the
  in-memory `keychain` fixture, never the real one.
- Keep site-specific details (host and VM names, IPs, live output) out of the
  repo. Audit logs (`*.jsonl`) hold them: never commit or package one.
- Changes to `scripts/check.py`, CI or this file need a person's review.
- High-risk areas: ask before changing behaviour in
  - password storage and migration (`config/targets.py`, `setup.py`)
  - redaction (`_redact.py`)
  - login, sessions and TLS (`client.py`)
  - what counts as `healthy` (`tools/health.py`, `vsphere/health.py`)
  - package contents (the sdist and wheel settings in `pyproject.toml`).
- **Done** means:
  - the criteria are met;
  - `python scripts/check.py` is green;
  - the README matches the change;
  - user-visible changes have a `CHANGELOG.md` entry;
  - this file is updated if the rules changed.

  Report the commands you ran and their results. A live check that couldn't run
  is reported as not run.

## Decisions

There are no separate decision records. Reasons are in module docstrings and
`CHANGELOG.md`. Follow them, or propose a change in the PR.
