# tripwire — project instructions

Local-first preflight utility: turns known workspace failure modes into fast, evidence-bearing
checks. `tripwire check` probes repository/session state; `tripwire command explain -- <cmd>`
classifies proposed command text. One-shot, read-only, no daemon/server. Authoritative shapes and
the v1 rule inventory live in [`docs/plans/master_plan.md`](docs/plans/master_plan.md) (§5, §6, §10).

## Stack

- Python 3.12+ (managed by uv); stdlib-only runtime (no third-party runtime deps).
- argparse CLI (no third-party CLI dependency).
- pytest / ruff / mypy (strict) — `dev` optional-dependency group only.

## Commands

Shell: PowerShell (primary) on Windows; commands are shell-agnostic via uv.

- `uv sync --extra dev` — create env + install dev tools
- `uv run pytest -q` — tests
- `uv run ruff check .` — lint
- `uv run ruff format --check .` — format check (never run write-mode across the repo)
- `uv run mypy --strict src` — types
- `uv run tripwire check [--root <path>] [--json]` — workspace preflight
- `uv run tripwire command explain [--json] -- <command>` — command-text risk explanation
- `uv run tripwire hook path --host claude|codex` — print the packaged PreToolUse hook's absolute path (one script serves both hosts)
- `uv run tripwire --version` — install health check
- `powershell -NoProfile -ExecutionPolicy Bypass -File tests/hooks/tripwire-pretool.tests.ps1` — hook behavioural suite (also run by `uv run pytest`)
- `powershell -ExecutionPolicy Bypass -File docs/tour/open-tour.ps1` — open the guided tour page

## Layout

- `src/tripwire/__init__.py` — public exports
- `src/tripwire/models.py` — `Finding` / `Report` shapes, `ExitCode`, `exit_code_for` (Step 1)
- `src/tripwire/cli.py` — argparse: `check` workspace probes + `command explain` classification + `hook path` + `--version`
- `src/tripwire/rules.py` — canonical rule registry with provenance (Step 2)
- `src/tripwire/workspace.py` — read-only git / worktree / session probes (Step 2)
- `src/tripwire/command.py` — conservative command tokenizer + classifier (Step 3)
- `src/tripwire/hook_assets.py` — locates the packaged host hooks (`tripwire hook path --host claude|codex`; both map to the one script) (V4-10 Step 6; codex 0.1.2)
- `hooks/claude/tripwire-pretool.ps1` — advisory PreToolUse hook for Claude Code and the Codex CLI, force-included into the wheel; ASCII-only; never resolves tripwire from the open project (V4-10 Step 6; Codex wrapper handling 0.1.2)
- `tests/hooks/` — PowerShell behavioural suite for the hook (run by `tests/test_hook_powershell.py`) + garbage anchor (V4-10 Step 6)
- `tests/` — baseline model + CLI-surface tests
- `tests/fixtures/` — frozen good / bad / ambiguous cases (Steps 2-4)

## Contract (authoritative shapes in docs/plans/master_plan.md §5, §6)

- Rule IDs: `TW-<AREA>-<NNN>@v<M>`, AREA in {GIT, WTR, SES, CMD, SHL, SEC}; defined once in `rules.py`.
- Severity: `warn` | `fail` | `unknown` (tripwire-local vocabulary, deliberate per-tool choice).
- Exit codes: `0` no blocking findings, `1` blocking findings, `2` invalid input / incomplete
  evaluation. `exit_code_for()` maps: any `fail` -> 1; else any `unknown` -> 2; else 0. Invalid
  *input* (no enclosing repo and no `--root`) also exits 2, handled at the CLI boundary.
- Report JSON: deterministic key order (`schema_version`, `target`, `findings`); readers tolerate
  older `schema_version`, refuse newer with an explicit error.

## Status

Steps 1-5 are marked DONE in [`docs/plans/master_plan.md`](docs/plans/master_plan.md) §7. The CLI runs workspace
probes and command classification; historical v1 validation is recorded in
[`docs/findings/v1-validation.md`](docs/findings/v1-validation.md).

## Gotchas

- CLI handlers in `cli.py` run the production evaluators. A `check` exit 0 means no blocking
  findings, not absence of advisory findings; retain explicit `unknown`/incomplete results.
- Everything beyond the pinned §5 finding/report fields is builder-decided; do not add fields to the
  pinned shapes without a plan change. The 0.1.2 `command explain` fields (`shell`, `unwrapped`,
  `inner_command`) are additive, optional, and recorded in docs/plans/master_plan.md §5.
- `command explain` unwraps a PowerShell `-Command` wrapper (the Codex CLI shell-call shape) and
  classifies the inner text; an ambiguous shape is classified as given. See README "Command
  classification".
