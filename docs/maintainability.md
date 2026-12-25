# Maintainability limits

`scripts/check.py` enforces these. Settings are in `pyproject.toml` and
`scripts/check.py`.

| Limit | Value | Scope |
|---|---|---|
| Complexity per function | 10 | All Python |
| Branches per function | 12 | All Python |
| Statements per function | 50 | All Python |
| Lines per file | 500 | `src/` |
| Duplicated code | under 6 similar lines, imports ignored | `src/` |
| `AGENTS.md` | 200 lines | Agents load all of it |

Split code by responsibility rather than raising a limit.

## Accepted exceptions

Each one is marked with `# noqa` on the function. Ruff reports a marker that is
no longer needed. A new exception needs the owner's agreement and a row here.

| Function | Over | Why it is accepted | Review when |
|---|---|---|---|
| `register_*_tools` in `tools/` | Complexity, statements | Ruff adds up every tool nested in the function. The tools inside are still checked one by one | Tool registration changes |
| `_check_functions` in `tools/health.py` | Complexity 14 | Groups the small per-area checks, which ruff adds up | A check is added |
| `get_health_summary` in `tools/health.py` | Complexity 13, 13 branches | Existing code that decides `healthy` or `incomplete`; splitting it now risks a false `healthy` | Its status rules next change |
