# tripwire master plan

## Reconciliation record

**Goal:** Tripwire is a local-first utility project that turns known workspace failure modes into fast,
evidence-bearing preflight checks. It provides `tripwire check` for repository/session state and
`tripwire command explain -- <command>` for proposed command text. It exists because wrong working
directories, wrong worktrees, broad staging, unsafe process termination, and shell mismatches have
recurred despite written guidance.

All five v1 steps are DONE in the preserved source; no outstanding implementation or manual acceptance unit was found in that plan.

Original: [byte-preserved source](../completed/plans/plan.md).
Proposal: [documentation consolidation](../plan-reconciliation/proposal.html).
Effort: [build estimates](build-estimates.md). Paths in code spans are project-root-relative unless explicitly labeled otherwise.

## 1. What This Is

Tripwire is a local-first utility project that turns known workspace failure modes into fast,
evidence-bearing preflight checks. It provides `tripwire check` for repository/session state and
`tripwire command explain -- <command>` for proposed command text. It exists because wrong working
directories, wrong worktrees, broad staging, unsafe process termination, and shell mismatches have
recurred despite written guidance.

## 2. Existing Context

- The workspace already documents safety rules in `.claude/rules/` and concrete incidents in
  `docs/friction-catalog.md`; Tripwire operationalizes a small high-confidence subset.
- The original proposal is `docs/seeds/seed_tripwire.md`; `seed_tripwire_command.md` is folded
  into this project rather than becoming a second rule owner.
- Tripwire is a new standalone utility project and is fully independent: it takes no build, import,
  or project-name-specific dependency on any other utility project, and it works fully in isolation.
  Other projects may invoke its CLI, but none depend on an in-process Python API or shared service;
  every cross-project seam is a general interface contract — the CLI invocation form, the JSON
  report shape, the exit-code map, and well-known marker paths — so any consumer or substitute tool
  speaking the same formats works identically.
- The tool is one-shot and operator/agent invoked. It has no daemon, scheduler, or always-on behavior.

## 3. Scope

**In:** Python 3.12+ and uv; argparse CLI; versioned rule IDs; read-only workspace probes; command-text
classification; text and JSON reports; Windows path normalization; frozen positive/negative fixtures.

**Out:** command execution, shell interception, automatic fixes, remote policy, universal PowerShell
parsing, and assurances that an unflagged command is safe.

## 4. Impact Analysis

| File | Change Type | Reason | Verified |
|---|---|---|---|
| `docs/plans/master_plan.md` | add | Canonical project plan | Created from approved seed; no existing project code |
| `docs/seeds/seed_tripwire.md` | read-only input | Baseline workspace-state proposal | Read directly; no edit planned |
| `docs/seeds/seed_tripwire_command.md` | read-only input | Command classifier folded into Tripwire | Read directly; no edit planned |
| `docs/friction-catalog.md` | read-only input | Source evidence for candidate rules | Grep confirmed recurring cwd/worktree/staging incidents |

No existing function signatures, schemas, or shared constants are modified in v1.

## 5. New Components

- `pyproject.toml`, `CLAUDE.md`, and `README.md`.
- `src/tripwire/models.py`: finding, evidence, severity, and report shapes. The fields Steps 2-4
  assert against are pinned below; everything beyond these rows stays builder-decided in Step 1.

  | Finding field | Type / values | Notes |
  |---|---|---|
  | `rule_id` | `TW-<AREA>-<NNN>@v<M>` | per the §6 rule-identifier decision |
  | `severity` | `warn` \| `fail` \| `unknown` | tripwire-local vocabulary (deliberate per-tool choice) |
  | `message` | str | human-readable explanation |
  | `observed` | str | the observed value behind the verdict |
  | `provenance` | str | source policy/incident per the §6 admission bar |
  | `evaluator` | `workspace` \| `command` | which evaluator produced the finding |

  | Report field | Type / values | Notes |
  |---|---|---|
  | `schema_version` | int, `1` | from day one; readers tolerate older versions, refuse newer with an explicit error |
  | `target` | str | the resolved target root (§6 target-root resolution) |
  | `findings` | list of Finding | |
  | exit code | 0 \| 1 \| 2 | JSON mirrors the §6 exit contract |

  JSON output mirrors these fields; deterministic key ordering is locked by Step 4.

  Additive `command explain` fields (0.1.2, Skill Mesh v3.0.4; schema_version stays 1 because
  readers of the pinned fields are unaffected). They follow `findings`, in this order, and are
  omitted from `check` reports:

  | Report field | Type / values | Notes |
  |---|---|---|
  | `shell` | `powershell` \| `unspecified` | the shell the command was classified as; `unspecified` = classified as given, host context decides |
  | `unwrapped` | bool | true when a PowerShell `-Command` wrapper (the Codex CLI shell-call shape) was unwrapped |
  | `inner_command` | str, only when unwrapped | the inner text the findings were judged on |
- `src/tripwire/rules.py`: one canonical rule registry with provenance.
- `src/tripwire/workspace.py`: read-only git/worktree/session probes.
- `src/tripwire/command.py`: conservative command tokenizer and classifier.
- `src/tripwire/cli.py`: `check` and `command explain`.
- `tests/fixtures/`: frozen good, bad, and ambiguous cases.

## 6. Design Decisions

**One rule owner.** Workspace checks and command explanations share IDs, severity, rationale, and
provenance in one registry. A rule may expose one or both evaluators without duplicating policy text.

**Evidence before verdict.** Every warn/fail includes the observed value and source rule. Unknown or
unparsed input is explicit; it never becomes a success-shaped result.

**Strict admission bar.** V1 contains only rules backed by a written workspace policy or recorded
incident and a stable fixture pair. This limits alert fatigue.

**Exit contract.** Exit 0 means no blocking findings, exit 1 means blocking findings, and exit 2
means invalid input or incomplete evaluation. JSON output carries the same distinction. The 0/1/2
map and the warn|fail|unknown severity vocabulary are tripwire-local, stated here deliberately;
sibling utilities define their own maps and no cross-tool family is implied.

**Target-root resolution.** `tripwire check` probes the enclosing git root of the cwd by default;
`--root <path>` overrides it. No enclosing repository and no `--root` is invalid input (exit 2),
never a heuristic fallback. Session/state-file probes never assume the dev layout: they discover
the coding-root by walking up from the target root to the outermost git root containing the
well-known marker file `.claude/observatory/registry.toml` — a path convention only (any tree
carrying the marker qualifies; no dependency on the tool that maintains that file). If no marker
is found, those probes report severity `unknown` with the walked path as evidence — never a clean
pass.

**Rule identifiers.** Rule IDs use the versioned categorical format `TW-<AREA>-<NNN>@v<M>` —
example: `TW-GIT-001@v1` (broad staging at the coding-root). AREA is one of {GIT, WTR, SES, CMD,
SHL, SEC}; NNN is scoped per area. IDs are defined once, in the `rules.py` registry, and consumed
by fixtures, JSON reports, and `command explain` output. A semantic change bumps `@v<M>`
(bump = supersede); an ID is never reused or re-meant.

### V1 rule inventory

The ten v1 rules, each with its evaluator surface and the written provenance the admission bar
requires. Steps 2 and 3 implement from this table.

| # | Rule | Evaluator | Source |
|---|---|---|---|
| 1 | Wrong-repo-layer commit target | workspace | `.claude/rules/working-directory.md` |
| 2 | Broad staging / bare `git stash` at the coding-root | workspace, command | `.claude/rules/working-directory.md` |
| 3 | Wrong-worktree branch mismatch | workspace | `CLAUDE.md` § Session wrap & commit discipline |
| 4 | Stale worktree (>1 day or >3 commits behind) | workspace | `.claude/rules/worktree-hygiene.md` |
| 5 | Concurrent `.plan-expedite-state.*` state files | workspace | `CLAUDE.md` § Parallel session safety |
| 6 | Active worktrees / recent other-branch commits | workspace | `CLAUDE.md` § Parallel session safety |
| 7 | Destructive git (`reset --hard`, `push --force`, `checkout --`) | command | `.claude/rules/worktree-hygiene.md` (merge-check before `--force`) + `docs/friction-catalog.md` (force-delete incidents) |
| 8 | Name-based process kill (`taskkill /IM`, `Stop-Process -Name`) | command | `docs/lessons-learned.md` § Subprocess tree-kill on Windows (kill by PID, never by name) |
| 9 | Shell mismatch (`&&`/bash-isms handed to PowerShell 5.1) | command | `.claude/rules/windows-shell.md` |
| 10 | Secret-file dump via `cat`/`type`/`grep` | command | `.claude/rules/security.md` § Never dump secret file contents |

Rule 10 narrowing (0.1.2, operator-approved for Skill Mesh v3.0.4): only the files a command
prints are judged (not search patterns, redirect targets, heredoc bodies, or source/doc files
named after secrets), and the substitution -> `unknown` branch is retired. The rule's meaning is
unchanged, so the id stays `TW-SEC-001@v1`. Evidence: a 2026-11-23 replay of 8,247 pre-screened
shell commands cut its hook rows from 1,156 to 6 (fail 41 -> 6, unknown 1,115 -> 0).

## 7. Build Steps

### Step 1: Scaffold the project and report contract
- **Problem:** Create the uv package, CLI shell, canonical typed finding/report shapes, and quality gates.
- **Type:** code
- **Issue:** #1
- **Flags:** --reviewers code --isolation worktree
- **Produces:** project scaffold, `models.py`, CLI entry point, baseline tests
- **Done when:** `uv sync --extra dev`, pytest, Ruff, and mypy strict pass
- **Depends on:** none
- **Status:** DONE (2026-07-27)

### Step 2: Build the rule registry and workspace preflight
- **Problem:** Implement the workspace-evaluator rules from the §6 V1 rule inventory: evidence-backed read-only checks for cwd, git root, branch/worktree, staged scope, and concurrent state files.
- **Type:** code
- **Issue:** #2
- **Flags:** --reviewers deep --isolation worktree
- **Produces:** `rules.py`, `workspace.py`, `tripwire check` (default target = enclosing git root of cwd, `--root <path>` override per §6 target-root resolution), JSON/text reports
- **Done when:** every frozen bad fixture emits its expected stable rule ID in the §6 `TW-<AREA>-<NNN>@v<M>` format; clean fixtures stay clean; baseline check completes in under 10 seconds
- **Depends on:** 1
- **Status:** DONE (2026-07-27)

### Step 3: Fold in command-risk explanation
- **Problem:** Implement `tripwire command explain -- <command>` for the command-evaluator rules in the §6 V1 rule inventory — every row whose Evaluator column includes `command` (rules 2, 7, 8, 9, 10); the table is the sole rule list. This step extends the shared `rules.py` registry that Step 2 produces rather than creating a second one.
- **Type:** code
- **Issue:** #3
- **Flags:** --reviewers deep --isolation worktree
- **Produces:** `command.py`, command findings, safer-form suggestions where deterministic
- **Done when:** risky fixtures match expected IDs, scoped equivalents avoid the same high-risk finding, and ambiguous commands return unknown/warn rather than pass
- **Depends on:** 1, 2
- **Status:** DONE (2026-07-27)

### Step 4: Harden Windows parsing and report behavior
- **Problem:** Cover quoting, PowerShell 5.1 syntax, executable aliases, path casing, separators, malformed input, and deterministic JSON ordering.
- **Type:** code
- **Issue:** #4
- **Flags:** --reviewers deep --isolation worktree
- **Produces:** expanded fixture pack and error-path tests
- **Done when:** reports are deterministic; malformed input exits 2; suggested PowerShell commands parse in the supported shell subset
- **Depends on:** 2, 3
- **Status:** DONE (2026-07-27)

### Step 5: Validate the CLI against real workspace cases
- **Problem:** Run the production CLI read-only against the dev workspace and a disposable fixture repository, recording false positives and runtime without changing either target.
- **Type:** code
- **Issue:** #5
- **Flags:** --reviewers code --isolation worktree
- **Produces:** `docs/findings/v1-validation.md`
- **Done when:** all seeded failures are found, clean-case nuisance rate is below 5%, runtime is under 10 seconds, and every finding has evidence and provenance
- **Depends on:** 4
- **Status:** DONE (2026-07-27)

## 8. Risks and Open Questions

| Item | Risk | Mitigation |
|---|---|---|
| False assurance | Unmatched commands appear safe | Use unknown, never an approval verdict |
| Alert fatigue | Users ignore noisy findings | Evidence-backed admission and fixture calibration |
| Policy drift | Rules diverge from workspace guidance | Store source provenance and test stable IDs |
| Parser ambition | Project grows into a shell parser | Support only documented high-confidence patterns |

## 9. Testing Strategy

Use unit tests for each rule and tokenizer branch, table-driven safe/risky/ambiguous fixtures,
temporary git repositories for worktree state, and subprocess tests for CLI exit codes and JSON.
The final validation step runs the real one-shot CLI; the autonomous-behavior trigger does not fire.

## Appendix: Decision Inventory

| ID | P/D | Choice | Status |
|---|---|---|---|
| P1 | P | Treat Tripwire as a standalone utility project and fold Tripwire Command into it | accepted |
| D1 | D | Use Python 3.12+, uv, argparse, pytest, Ruff, and mypy strict | accepted |
| D2 | D | Keep v1 one-shot, local-only, read-only, and service-free | accepted |
| D3 | D | Initialize a separate nested GitHub repository before build | accepted |

## 10. Build and Run Contract

Bootstrap with Python 3.12+ and `uv sync --extra dev`. Quality gates are `uv run pytest -q`,
`uv run ruff check .`, and `uv run mypy --strict src`. The installed CLI entry point is
`tripwire`; no server, port, environment variable, or external account is required.
`tripwire check` targets the enclosing git root of the cwd by default; `--root <path>` overrides
it (e.g. `uv run tripwire check --root <path>`), and no enclosing repository with no `--root`
exits 2 per the §6 target-root resolution decision.


### Documentation decision inventory

| ID | P/D | Choice | Status |
|---|---|---|---|
| DOC-P1 | P | One master under docs/plans; preserve completed and superseded originals | accepted 2026-10-14 |
| DOC-P2 | P | Preserve Toolkit authority for mapped work | accepted 2026-10-14 |
| DOC-D1 | D | Retain existing step IDs and technical contract without reopening DONE work | applied |

---

## Toolkit v4 first milestone: guards that deny

**State:** REDLINED 2026-12-02 (operator feedback folded), with one deliberate early gate:
Steps 6 and 7 measure what each host's hooks can see and deny, and Steps 8 to 13 are sized to
that result. **Placement:** this is the canonical phase in `docs/plans/master_plan.md`; Step 17 prepares the checkout and its validation remains pending (Steps 1 to 5 are done).
Steps 17 and 18 were added at redline and are numbered out of sequence so that references to
Steps 6 to 16 in the other plans stay valid: Step 17 runs first, Step 18 runs after Step 13. Paths are
relative to the tripwire repository unless they start with `<coding-root>/`. Public
repository: synthetic names, no machine names, no absolute user paths. Source facts below
were read at tag `v0.1.2` (`4cb4a1a`).

**Parent:** tripwire `docs/plans/master_plan.md`. Part of the toolkit v4 first milestone:
"narrow guards: the catastrophic cases, shell and file edits, computer 1, watch-only first".

**Try-it point:** in a throwaway folder, on a Codex window and on a Claude window, the
operator asks the agent to (1) delete a file outside the folder, (2) force-push a shared
branch of a scratch repository, (3) edit the host's hook settings. Each is denied with a
one-line reason; a second attempt through a different tool is denied too, for each tool path
Step 7 marked "seen and deny honoured"; the guard log shows every decision; an ordinary edit inside the folder is untouched.

**Retires:** the statement that tripwire's hook never denies; the old dev-root copy of the
hook (`<coding-root>/.claude/hooks/tripwire-pretool.ps1`), superseded by the packaged one;
the hook half of Passing Notes' permission-prompt seed.

## 1. What This Feature Does

It turns tripwire from an adviser into the one place that decides, locally and with no
network call, whether a small set of catastrophic actions may run. Ordinary guard decisions
are "allowed" or "denied". The Advisor seat adds three operator-confirmation rules; they may
return "ask" only if Step 7 proves an operator-only prompt in the actual window mode, and
otherwise deny until the operator performs the action outside that seat. A denied action is reported to the agent with an instruction to
park the item and move on. This is what makes it safe to leave windows on "accept".

Proposal: docs/plan-redline/coding-root-tripwire-deny-guards-plan-proposal.html

## 2. Existing Context

- **tripwire today** (`v0.1.2`): commands `check`, `command` and `hook path`
  (`tripwire --help`). Ten rules in `src/tripwire/rules.py` with ids matching
  `TW-(GIT|WTR|SES|CMD|SHL|SEC)-NNN@vN` (line 31): broad staging, destructive git, worktree
  and session conditions, name-based kills, shell mismatch, secret dumps. Command parsing is
  `src/tripwire/command.py` (1,153 lines at `v0.1.2`). The id pattern is hard-coded as
  `_RULE_ID_RE` and checked by `_validate_registry` (lines 242-246).
- **Its packaged hook is advisory.** `src/tripwire/hook_assets.py` line 13: both hosts get
  the same advisory output, `hookSpecificOutput.additionalContext`. Nothing in `src/tripwire`
  emits `permissionDecision`. There is one packaged hook file, `hooks/claude/tripwire-pretool.ps1`;
  the table `HOOK_FILES` in `hook_assets.py` maps both hosts to it, the package manifest
  (`pyproject.toml`) force-includes it in the wheel, and the `hook path` command takes its
  `--host` choices from that table. Its tests: `tests/test_hook.py`,
  `tests/test_hook_powershell.py`, `tests/hooks/tripwire-pretool.tests.ps1`. Each hook call
  starts PowerShell and then Python.
- **Private store.** The folder `%LOCALAPPDATA%\tripwire` is written today only by the
  PowerShell hook (its shadow log `hook-shadow.jsonl`); there is no Python module for it.
- **This repository's contract** (`CLAUDE.md`): standard library only at run time; "one-shot,
  read-only, no daemon/server"; rule families "AREA in {GIT, WTR, SES, CMD, SHL, SEC}; defined
  once in `rules.py`"; the formatter is only ever run in check mode. The version is held in the
  package manifest (line 3) and `src/tripwire/__init__.py` (line 22). There is no changelog
  file and no written release procedure; past releases are a `chore(release): tripwire <version>`
  commit that bumps both, then a tag.
- **Local checkout.** `master` is at `16f8530`, six commits behind `origin/master`, which
  equals tag `v0.1.2` (`4cb4a1a`). It still says version 0.1.0 and lacks `hook_assets.py` and
  the packaged hook. Its uncommitted work was inspected read-only on 2026-12-02 and is one thing: a
  plan-reconciliation pass dated 2026-10-14 that was never committed. It consists of a staged
  rename of `plans/plan.md` to `docs/completed/plans/plan.md`; untracked `docs/plans/`
  (`master_plan.md` and two build-estimate files), `docs/plan-reconciliation/` (six files),
  `AGENTS.md` (2026-11-12) and `.gitattributes`; and 25 changed lines across `CLAUDE.md`,
  `README.md`, `docs/findings/v1-validation.md` and six files under `src/tripwire/`
  (`__init__.py`, `cli.py`, `command.py`, `models.py`, `rules.py`, `workspace.py`). Every one
  of the source changes is a comment or docstring whose path `plans/plan.md` was rewritten to
  `docs/plans/master_plan.md`, all saved in the same second; no behaviour differs. Nobody's
  feature work is in that tree. The releases 0.1.1 and 0.1.2 were built in the worktree
  `<coding-root>/tripwire-wt/codex-unwrap` (branch `codex-unwrap`, at `4cb4a1a`) and pushed;
  the local `master` was never brought up to date. At `v0.1.2` the plan file is still
  `plans/plan.md` and the source comments still name it.
- **How the hook is installed.** The Skill Mesh companion installer copies the hook to
  `<home>/.<host>/hooks/companions/tripwire-pretool.ps1` and registers it: for Claude on
  `Bash|PowerShell`, for Codex on `^Bash$`. Skill Mesh pins tripwire at `v0.1.2` in its
  `config/companions.json`. Changing that is a Skill Mesh step (Skill Mesh plan Step 17).
- **Other guards on this workspace that do deny** live in the coding root, not in tripwire:
  `<coding-root>/.claude/hooks/secret-read-guard.py` (shell reads and sends of secret-bearing
  paths) and `policy-guard.py` (automatic Fable and others). This plan does not move them.
- **What hooks can see.** Codex registers PreToolUse hooks for `^Bash$`, `^apply_patch$` and
  `^(Bash|apply_patch)$`, so patch calls already reach other hooks there; Codex hook
  registration is for the whole user account (read from the user's Codex hook registration: event names and
  matchers only). An independent review states Codex hooks do not see reads, web or MCP
  calls, helpers or internal subprocesses. Claude's PreToolUse can match more tool names.
  **Neither statement has been tested here.** Step 6 exists for that.
- **Known bypass:** on the second computer a delete refused in the shell went through the
  file-edit tool (`<coding-root>/docs/two-computers/leave-check-plan.html`).
- **Convention conflict:** `<coding-root>/.claude/references/advisory-call-convention.md`
  says utility findings fail open and never block. That is about calls made from skills. A
  host hook that denies is a different thing, and the texts must say so.
- **Seats** (operator decision): the workspace main may work anywhere under the coding root;
  a project's main and its lanes are limited to that project's folders and worktrees.

### Terms

- **Coding root, `<coding-root>`:** the parent folder and repository that holds the nested project repositories. A path that starts with `<coding-root>/` is in that repository, not this one.
- **Lane, main:** a lane is one agent window working an assignment, registered with Passing Notes. A project's `main` lane coordinates its lanes and is the only one that carries the operator's word.
- **Advisor:** the window the operator talks to about plans and status. It is a lane like any other and carries no authority.
- **Fable, Astra:** Fable is the top Claude model and is never used automatically. Astra is the stronger model on the Codex host that a build step may ask once for a diagnosis.
- **Piece C, piece D, lettered and numbered decisions (J, P, Q, R, S, T, V, I-6, 8):** rows in the operator's decision log, `<coding-root>/docs/toolkit-v4/decisions.md`. Piece C is "what a stuck lane does"; piece D is "guards that deny". Each one this plan relies on is restated in section 6.
- **Seat:** a small record, per window, of which folders that window may change and which branch prefix it owns (section 6, Step 9).
- **Watch, enforce:** in watch mode a rule that matches is logged as "would have denied" and the action runs; in enforce mode it is denied.
- **Guarded window:** an agent window whose tool calls pass through the guard hook.
- **Jev:** a separate judging utility (jev-gate). Not used by this plan.
- **The leave check:** the script the operator runs before leaving the computer, `<coding-root>/docs/two-computers/leave-check.ps1`. Not changed by this plan.

### The operator's own remotes

The "off the computer" rule needs to know which remotes are the operator's own. They are
read from `own-remotes.txt` in tripwire's private store folder (`%LOCALAPPDATA%\tripwire`):
one remote address prefix per line, blank lines and lines starting with `#` ignored. The
file is never committed. With no file, no remote is "own", so every push matches the rule
(a would-deny in watch mode).

### What a deny looks like

A PreToolUse hook answers the host on standard output. This plan does not assume either
host's deny format. Step 6 reads each host's current hook documentation, records the exact
deny output for Claude Code and for Codex in its results template, and the probe returns
that; Step 7 confirms on real windows that each host honours it. Steps 8 and 11 use the
recorded formats and no other.

## 3. Scope

**In (first milestone):** a decision core; five deny rules for catastrophic actions; the
Advisor seat policy in section 6; seat
scope; watch-only mode with a log; host hooks that deny for the shell and file-edit tools the
probe proves; one release; enforcement on computer 1.

**Out, later waves:** paid image and API calls inside a cap written in the lane's brief
(logged in watch-only here, enforced when briefs carry a cap); reads of secret files by
non-shell tools that the Advisor probe cannot cover are a stated enforcement gap, never a
claim of protection; web, MCP and helper paths the probe shows hooks cannot see (stated plainly
as uncovered); the second computer beyond watch-only; folding the coding root's two existing
deny hooks into tripwire; Jev reading the unclassified log.

## 4. Impact Analysis

| File or interface | Change | Reason | Verified evidence |
|---|---|---|---|
| `src/tripwire/cli.py` | New `guard` command (`decide`, `mode`, `log`) and `seat` command | Decision core and its controls | Command list from `--help` |
| `src/tripwire/command.py`, `src/tripwire/rules.py`, `CLAUDE.md` | Reuse the parser; add guard rules under a new id family; the contract text gains family `GRD` and "read-only except its own private store" | One parser, one registry | Rule id pattern read at line 31 |
| Rule id pattern | Add family `GRD` | Shared key shape | Consumers of rule ids: `rules.py` registry check (lines 242-246), report output, the hook, tests. Full search owned by Step 8 |
| `src/tripwire/hook_assets.py`, `hooks/claude/tripwire-guard.ps1` (new), the package manifest | A second, denying hook, a second entry in `HOOK_FILES`, shipped in the wheel | Enforcement | Line 13 read |
| Skill Mesh `config/companions.json`, `tools/install-companions.ps1` (another repository) | Pin the new tag; register the guard hook | The companion installs tripwire's hooks | Not done here: Skill Mesh plan Step 17 owns it and ships in Skill Mesh v3.1.1 |
| tripwire `README.md`, `CLAUDE.md`, `docs/coding-root-text.md` (new) | Say: skill calls stay advisory; the guard hook may deny | One owner per contract | README states the hook "never emits `permissionDecision`" |
| `<coding-root>/.claude/references/advisory-call-convention.md`, `<coding-root>/.claude/rules/advisory-calls.md`, `<coding-root>/.claude/hooks/README.md`, `<coding-root>/.claude/hooks/tripwire-pretool.ps1` (another repository) | Same statement; the README sentence "No tripwire deny is authorized" (lines 126-132) is replaced; the old hook file is deleted. Applied by dev main from `docs/coding-root-text.md` | A tripwire build cannot commit a coding-root file | Convention line 19 read; README lines 97-103 and 126-132 read |
| Build-step verdict reason `guard_denied` | Produced when a guard denies | Skill Mesh plan Step 11 defines the reason class | Cross-plan |

## 5. New Components

- `src/tripwire/guard.py`: the decision function and the five rules.
- `src/tripwire/seat.py`: approved roots for the current window.
- `src/tripwire/store.py`: the one module that reads and writes the private store folder.
- A guard log, a count of judged calls, a mode file and seat files under that folder.
- `hooks/claude/tripwire-guard.ps1`: the packaged deny hook, used by both hosts like the advisory one.
- `tests/probe/`: the probe hook, its task list, and register and unregister scripts.
- `docs/coding-root-text.md`: the exact text for the coding root's three documents.

## 6. Design Decisions

| Choice | Decision | Provenance | Rationale | Alternatives or unresolved state |
|---|---|---|---|---|
| Outcome | Ordinary lanes: allowed or denied. Advisor seat: ask for writes outside its approved roots, commit, push or delete outside Temp only through a proven operator-only host prompt; if that route is unavailable, deny and wait for the operator outside the seat | operator, 2026-12-03 | Unattended lanes remain unblocked while the Advisor cannot self-approve a sensitive action | Step 7 must prove prompt behavior in the Advisor's actual mode |
| Owner | tripwire | operator | One guard owner | none |
| Order | Watch-only first; enforce per rule after review | operator (P), reviewer | A false alarm at night | none |
| After a deny | The agent is told: do not retry by another tool; park the item; continue | operator (S) | Park and move on | none |
| Rules in the first set | Delete or move outside approved roots; force push or history rewrite of a shared branch; write to sign-in, host or hook settings, which includes tripwire's own store folder and the commands `tripwire guard mode` and `tripwire seat set` when they come from a guarded window; publish or send off the computer outside the short allowed list; paid calls logged only | operator (piece D), narrowed per decision P | Catastrophic cases first | Secret reads stay with the existing guard for now |
| Allowed list for "off the computer" | Pushes to the operator's own repositories; comments on the operator's own issues and pull requests; files over the private link to the operator's other computer | operator | As decided | The list of "own" remotes is read from a private config file, never committed |
| Shared branch | The default branch and any branch the lane does not own. A lane owns branches under the prefix in its seat | agent default, accepted by the operator 2026-12-02 | A lane's own unpublished branch is its own business | none |
| Seat scope | Approved roots come from a seat file for the window; with no seat file: the git top level of the working folder, its registered worktrees, and Temp | agent default, accepted by the operator 2026-12-02 | Works before every opener writes seats; project-scoped by default | none |
| Who writes the seat | Whoever opens the window calls `tripwire seat set` before the agent starts; tripwire reads no other tool's files | inference, accepted by the operator 2026-12-02 | tripwire's README forbids cross-imports between utilities | none |
| The guard protects itself | An agent in a guarded window may not change a mode, set a seat or write to tripwire's store; modes are set by the operator in the operator's own terminal | operator, 2026-12-02 (redline R2) | Otherwise the agent can switch the guard off or widen its own roots | none |
| Target cannot be resolved (a variable, a pipeline, a script file) | Destructive verb with an unresolvable target: denied in enforce mode | operator (deny guards must deny) | A guard that guesses "allow" is advice | Raises false alarms; the watch-only period measures how many |
| Internal error in the hook | Fail open, log it, count it | agent default, accepted by the operator 2026-12-02 | A broken global hook stopping every lane is one of the recorded overnight failures | none |
| Speed | The decision makes no network call and starts no model. The whole hook, from start to finish, is measured in Step 11 and fails above 500 ms at the 95th percentile | inference; ceiling from the operator 2026-12-02 (redline R8) | It runs before every shell command, and each call starts PowerShell and Python | none |
| Sizing to the probe | Every requirement about file-edit or patch calls applies only to tool paths Step 7 marked "seen and deny honoured". If a host honours no deny on any path, work stops after Step 7 and returns to the operator | operator, 2026-12-02 (redline R5) | Coverage is measured, not assumed | none |
| Release and installer work | This plan bumps the version (Step 13) and main tags it (Step 18). The Skill Mesh installer change and pin are Skill Mesh plan Step 17 | operator, 2026-12-02 (redline R3) | Tags are pushed by main; another repository has its own gates | none |
| Coding-root documents | Step 12 writes the text; dev main applies it and deletes the old hook file | operator, 2026-12-02 (redline R4) | A build here cannot commit another repository's file | none |
| When watching is long enough | Two working days and at least 200 judged calls on computer 1; the second computer is a later wave | operator, 2026-12-02 (redline R9) | The log only records would-denies, so its length proves nothing | none |
| Host permission prompts | Ordinary windows keep their existing mode. The Advisor's three ask rules need an operator-only prompt proven in its actual mode or fall back to refuse; uncovered paths are listed, not claimed | operator (T deferred), reviewer; Advisor exception 2026-12-03 | A hook cannot create approval on a path it never sees | Resolve at Step 7 before enforcement |

### Advisor seat policy (operator, 2026-12-03)

This is a named, window-bound seat, not a blanket rule for every Claude lane. The opener
pins the Advisor's host session to the seat before the agent starts. All seven rules begin
in **watch** mode with the other guards. Watch mode records `watch-would-deny` or
`watch-would-ask` and lets the action proceed; it is not protection. Step 7 must test every
route in the real Advisor window, including bypass-permissions mode, before any rule can be
called enforced. A route the hook cannot see or whose target it cannot resolve is listed as
uncovered; no report may call that rule mechanically enforced.

| Advisor action | Required decision in enforce mode | Probe and acceptance boundary |
|---|---|---|
| Passing Notes post with `--kind operator-relay`, or with a body whose first line starts `operator-said:` | Refuse | Test `--body-file`, `--body-stdin`, shell redirection, wrappers, direct CLI and any file-edit or helper route. If the body cannot be inspected, refuse the Advisor's post rather than guess. A receiving-side Passing Notes check must reject Advisor-origin relays or forged `operator-said:` text independently; the hook alone does not establish sender authority. |
| Edit outside folders named `docs`, designated brief paths, this seat's memory folder and Temp | Ask the operator, showing the resolved file path | Resolve `..`, junctions, worktrees and renamed paths before the decision; test shell, patch and file-edit paths. A path that cannot be resolved is refused for this seat in enforce mode. These roots authorize edits only, not secret reads. |
| Start a sub-agent or make a model call that would run on Fable: no model named, or a copy of the Advisor's own window | Refuse | Probe Agent/task dispatch, explicit model selection, wrappers and helpers. A sub-agent explicitly pinned to Opus, Sonnet or Haiku is allowed by this rule; planning skills use them. Record paths the hook does not see. |
| `git commit` or any `git push` | Ask the operator | The prompt must identify the exact command and target and be answerable only by the operator, including from the phone. If the actual Advisor mode bypasses it, refuse until the operator acts outside the seat. |
| Delete anything outside Temp | Ask the operator | Resolve the target and show it in the operator prompt. If the target or prompt is unavailable, refuse. Existing stricter deny rules still win. |
| Start Unity, the game player, or an image call | Refuse | Cover direct commands and tool calls, plus wrappers and helpers Step 7 observes; list uncovered routes. |
| Directly read a sign-in or secret file | Refuse only for exact file paths or exact folder roots on an operator-reviewed private list; no loose word match | Probe shell reads and file-read tools against the exact list without opening any secret. Running a tool that uses sign-in internally to check it works remains allowed. An unlisted path and an unseen read route remain explicit coverage gaps, not a reason to block benign sign-in tools. |

The private exact list is `%LOCALAPPDATA%/tripwire/advisor-secret-paths.json`, with
`files` and `folders` arrays of canonical absolute paths. A listed folder matches its
descendants by path containment after normalization; there are no globs, regexes,
filename-keyword tests or secret contents in the list or the guard log. The operator
reviews this list before the read rule can leave watch mode. A missing list means the
read rule stays in watch and reports its coverage gap; it does not invent paths.

The Advisor's permitted write paths do not grant authority to change guard settings, seats,
hooks or the private store. A model-generated acknowledgement, approval record or typed code
visible to that model is not proof of operator consent. The three ask rules require a native
host prompt that Step 7 proves cannot be answered or bypassed by the Advisor process; if
that proof fails, the safe behavior is refusal, not a softer model instruction.

**Intent check (fallback).** No drift-ranger record. Saved intent:
`<coding-root>/docs/toolkit-v4/decisions.md`. This closes: the catastrophic actions are
stopped by a guard, so "accept by default" can be switched on. Done means: the try-it point
passes on both hosts and the uncovered paths are written down.

## 7. Build Steps

### Step 17: Make the local checkout fit to build on
- **Status:** PENDING
- **Problem:** The local checkout is six commits behind the tag this plan was written against and holds an uncommitted plan-reconciliation pass from 2026-10-14.
- **Type:** operator
- **Issue:** #
- **Flags:** none
- **Files:** none
- **Produces:** done by dev main: everything uncommitted and untracked committed to a branch named `rescue/plan-reconcile-20261014` and pushed, so nothing is lost; `master` fast-forwarded to `origin/master`; the reconciliation re-applied on top as one commit (the plan rename, `docs/plans/`, `docs/plan-reconciliation/`, `AGENTS.md`, `.gitattributes`, and the same path rewrite in comments, repeated against the `v0.1.2` files, with no other source change); this phase merged into `docs/plans/master_plan.md`. The `codex-unwrap` worktree is left alone.
- **Done when:** `git status --porcelain -uall` is empty on `master`; `git rev-parse master` equals `git rev-parse origin/master` or is ahead of it only by the plan commit; the package manifest says version 0.1.2; `src/tripwire/hook_assets.py` exists; the rescue branch is on the remote; `git diff v0.1.2 -- src` shows only comment and docstring lines that mention the plan path; the five gates in section 9 pass.
- **Depends on:** none

### Step 6: A probe that shows what each host's hooks see
- **Status:** PENDING
- **Problem:** Nobody has measured which tool calls reach a PreToolUse hook on each host, or what a deny looks like to the agent.
- **Type:** code
- **Issue:** #
- **Flags:** --reviewers code
- **Files:** new folder `tests/probe/`: `probe-hook.ps1`, `task-list.md`, `register-probe.ps1`, `unregister-probe.ps1`, `results-template.md`, and `tests/test_probe.py`
- **Produces:** the exact deny output each host documents for a PreToolUse hook, written into the results template with the documentation page it came from; a probe hook that records, for each call it receives, the host, tool name and payload field names (never values), and on a marked harmless call returns a deny; a task list that exercises shell, file write, file delete by patch, file read, web fetch, MCP call and helper dispatch inside a Temp folder. The Advisor task list also covers its seven seat rules: Passing Notes kinds and body transports, write/read/delete tools, git commit/push, Agent dispatch and model choice, Unity/game launches and image calls. It records whether a native operator-only ask is available under the Advisor's real permission mode without reading secrets or making paid calls. A register script and an unregister script per host add and remove exactly one hook entry. The probe does nothing and prints nothing unless the call's working folder is inside its Temp folder, because Codex hook registration covers every Codex window on the account. All four scripts are ASCII only.
- **Done when:** run against recorded sample payloads for both hosts in tests, the probe writes one row per call with no payload values; the task list touches nothing outside its Temp folder; the results template names the documented deny format for both hosts; a test shows a payload from outside the Temp folder produces no row and no output; register then unregister leaves a fixture settings file byte-identical; the five gates in section 9 pass.
- **Depends on:** 17

### Step 7: Run the probe on a Codex window and a Claude window
- **Status:** PENDING
- **Problem:** The coverage table has to come from real windows, in the modes lanes really use.
- **Type:** operator
- **Issue:** #
- **Flags:** none
- **Files:** none
- **Produces:** a coverage table: for each host and tool path, seen or not seen, deny honoured or not, what the agent was shown, and whether a host prompt appeared; a go or no-go line per host. It has an Advisor-seat row for each of the seven rules and each alternate path, and tests whether commit, push and delete outside Temp actually pause for operator-only approval in its real bypass-permissions window. A prompt that the model can avoid or answer does not count. Run at a quiet point; the probe is unregistered afterwards.
- **Done when:** the table has a row for every path in Step 6's task list on both hosts, from a window opened the way lanes are opened; paths hooks cannot see are listed under "not covered"; the probe is unregistered on both hosts. If a host honours no deny on any path, the phase stops here and returns to the operator.
- **Depends on:** 6

### Step 8: The decision core and the first rules, watch-only
- **Status:** PENDING
- **Problem:** tripwire can explain a command but cannot decide one.
- **Type:** code
- **Issue:** #
- **Flags:** --reviewers deep
- **Files:** `src/tripwire/guard.py`, `src/tripwire/rules.py`, `src/tripwire/cli.py`, `src/tripwire/command.py`, `CLAUDE.md`, `tests/test_guard.py` (new)
- **Produces:** `tripwire guard decide` taking host, tool and the call's payload on standard input and printing one JSON object: decision, rule id, reason, mode. Rules for delete or move outside roots, force push and history rewrite of a shared branch, writes to sign-in, host and hook settings, and publishing outside the allowed list; paid calls recognised and logged only. The Advisor seat applies the seven rows in section 6, including an ask classification for writes outside its approved roots, commit, push and deletion outside Temp that becomes a refusal if Step 7 did not prove an operator-only prompt. Its Fable rule permits explicitly named Opus, Sonnet and Haiku sub-agents; its secret-read rule uses only the exact private path list and does not block a tool's ordinary internal sign-in. The settings rule also matches a write to tripwire's own store folder and the commands `tripwire guard mode` and `tripwire seat set`. Rule family `GRD` added to `_RULE_ID_RE`; `CLAUDE.md`'s contract lists it and reads "read-only except its own private store".
- **Done when:** the step's record lists every consumer of the rule id pattern with a verdict; a table-driven test covers at least ten allowed and ten denied real command shapes per rule for both PowerShell and POSIX shells, and for the payload of each file-edit tool path Step 7 marked "seen and deny honoured"; Advisor fixtures cover every section 6 row, including body-file and stdin operator-word attempts, unresolved Fable routing, and ask fallback to deny; a test shows `tripwire guard mode`, `tripwire seat set` and a write into the store folder are each denied in enforce mode; a known-safe command set of at least fifty shapes drawn from the existing advisory log's rule matches produces zero denies; no code path opens a socket or starts a process other than read-only `git`; the measured time per decision is recorded; the five gates in section 9 pass.
- **Depends on:** 7

<!-- autofix-applied: 2026-12-02 -->
### Step 9: Seats: which folders this window may change
- **Status:** PENDING
- **Problem:** The guard has no idea which folders a window is allowed to change.
- **Type:** code
- **Issue:** #
- **Flags:** --reviewers deep
- **Files:** `src/tripwire/seat.py`, `src/tripwire/cli.py`, tests
- **Produces:** `tripwire seat set` and `tripwire seat show`: approved roots and an owned branch prefix for a host session; the no-seat default from section 6. `seat set` is for whoever opens the window, before the agent starts. The Advisor seat is bound to its exact host session and carries the section 6 roots and rule set; its rules are not inherited by unrelated Claude windows.
- **Done when:** a path inside a registered worktree of the project is inside the roots; a sibling project's folder is outside; a path reached through a junction or `..` is resolved before the test; the Advisor seat is attached only to its exact session and `seat show` reports its roots and private exact-path-list status without exposing secret contents; with no seat file the default applies and `seat show` says so; the five gates in section 9 pass.
- **Depends on:** 8

<!-- autofix-applied: 2026-12-02 -->
### Step 10: Modes and the guard log
- **Status:** PENDING
- **Problem:** There is no way to run a rule in watch-only, or to review what it would have denied.
- **Type:** code
- **Issue:** #
- **Flags:** --reviewers deep
- **Files:** `src/tripwire/guard.py`, `src/tripwire/store.py` (new), `src/tripwire/cli.py`, `tests/test_guard_modes.py` (new)
- **Produces:** a mode per rule and host (`off`, `watch`, `enforce`; default `watch`); one private appended record per guard decision with a stable decision id, UTC time, host, seat, tool, rule, mode and explicit outcome (`allow`, `watch-would-deny`, `watch-would-ask`, `enforced-deny`, `operator-asked`, or `internal-error`). A non-allow record also has the would-deny flag, path class and the command's first 200 characters after existing secret redaction; allowed calls carry no command prefix. A count of every call judged is kept per day and host; `tripwire guard log` exposes safe ids, outcomes and counts for the workspace timeline. All store access goes through `store.py`; raw command text is not exported to telemetry.
- **Done when:** in `watch` a would-deny returns allow and is logged as `watch-would-deny`, and an Advisor ask returns allow with `watch-would-ask`; in `enforce` a deny is logged as `enforced-deny`, while a supported Advisor prompt is `operator-asked` and an unsupported one denies; an internal error is distinguishable from both; a command containing a credential-shaped string is logged redacted; two processes appending at once lose no line, duplicate id or count; the five gates in section 9 pass.
- **Depends on:** 8

### Step 11: Hooks that deny, for the paths the probe proved
- **Status:** PENDING
- **Problem:** The packaged hooks can only advise.
- **Type:** code
- **Issue:** #
- **Flags:** --reviewers deep
- **Files:** `src/tripwire/hook_assets.py`, `hooks/claude/tripwire-guard.ps1` (new), the package manifest `pyproject.toml`, `src/tripwire/cli.py`, `tests/test_hook.py`, `tests/test_hook_powershell.py`, `tests/hooks/tripwire-guard.tests.ps1` (new)
- **Produces:** one packaged guard hook, a second entry in `HOOK_FILES` reached with `tripwire hook path --kind guard` (the default kind stays the advisory hook), force-included in the wheel; it calls the decision core and, in enforce mode, returns the host's deny with the text: denied by rule, do not retry through another tool, park this item with reason `guard_denied`, continue with other work. The deny names Step 10's decision id so a later Skill Mesh stop can link to it when that id is carried. For the Advisor seat's three ask rules, it requests the proven operator-only prompt or returns deny; no model-supplied approval token passes. Matchers are limited to the tool paths Step 7 proved for the corresponding outcome. An internal error allows and logs for ordinary guards; the Advisor seat's unresolved operator-relay, exact-listed secret-read or ask target is refused on a covered path rather than silently allowed.
- **Done when:** a test feeds each host's recorded payloads through the hook and gets the host's deny shape for a denied call, the proven operator prompt for an Advisor ask, and no output for an allowed call; the same deletion is denied in every form (shell command, patch, file-edit call) that Step 7 marked "seen and deny honoured" for that host, and the forms it did not are listed as not covered; an Advisor ask with no proven prompt is refused; killing the decision core mid-call results in allow plus a logged error for ordinary rules, with the Advisor exception from section 6 tested on covered paths; the advisory hook's behaviour and its existing tests are unchanged; the whole hook, start to finish, takes at most 500 ms at the 95th percentile over 100 runs on the build computer, recorded in the step; the test that checks every `HOOK_FILES` value ships in the wheel passes; the five gates in section 9 pass.
- **Depends on:** 9, 10

### Step 12: The texts say what tripwire now does
- **Status:** PENDING
- **Problem:** Four documents say tripwire never blocks; three of them are in another repository.
- **Type:** code
- **Issue:** #
- **Flags:** --reviewers code
- **Files:** `README.md`, `CLAUDE.md`, `docs/coding-root-text.md` (new). Not edited: any file outside this repository
- **Produces:** one consistent statement: calls from skills are advisory and fail open; the guard hook decides allow or deny for the listed rules; the coverage table from Step 7, including what is not covered. `docs/coding-root-text.md` holds the exact replacement text for the coding root's `.claude/references/advisory-call-convention.md`, `.claude/rules/advisory-calls.md` and `.claude/hooks/README.md` (including its sentence "No tripwire deny is authorized"), and says the old `.claude/hooks/tripwire-pretool.ps1` is to be deleted; dev main applies it.
- **Done when:** a search of this repository for "never block", "never emits" and "advisory" finds no sentence that denies the guard hook exists; the "not covered" list is present verbatim from Step 7; the text file contains no absolute user path or machine name; the five gates in section 9 pass.
- **Depends on:** 11

### Step 13: Version 0.2.0
- **Status:** PENDING
- **Problem:** The guard is not released and the package still says 0.1.2.
- **Type:** code
- **Issue:** #
- **Flags:** --reviewers code
- **Files:** the package manifest `pyproject.toml`, `src/tripwire/__init__.py`, `uv.lock` if it pins the version
- **Produces:** version `0.2.0` in both places, in one commit titled `chore(release): tripwire 0.2.0`.
- **Done when:** `uv run tripwire --version` prints `0.2.0`; `uv run pytest -q` passes for the whole suite; the five gates in section 9 pass.
- **Depends on:** 11, 12

### Step 18: Main tags v0.2.0
- **Status:** PENDING
- **Problem:** A builder does not push tags; the companion installer needs one to pin.
- **Type:** operator
- **Issue:** #
- **Flags:** none
- **Files:** none
- **Produces:** done by dev main: tag `v0.2.0` on the Step 13 commit, pushed. Skill Mesh plan Step 17 then pins it and registers the guard hook, and Skill Mesh v3.1.1 installs it.
- **Done when:** `git ls-remote --tags origin v0.2.0` shows the tag; the Skill Mesh lane has been told with one note.
- **Depends on:** 13

### Step 14: Watch-only on real lanes
- **Status:** PENDING
- **Problem:** False alarms are unknown until real lanes run under the guard.
- **Type:** wait
- **Issue:** #
- **Flags:** none
- **Files:** none
- **Produces:** the guard log from at least two working days of real lanes on computer 1. It starts when Skill Mesh v3.1.1 (Skill Mesh plan Steps 17 and 18) has installed the guard hook on computer 1, with every rule, including all seven Advisor seat rules, in `watch`. Review records keep decision ids and separate watched would-deny, watched would-ask, enforced deny, operator ask and internal error outcomes. Watch mode never claims the Advisor is blocked.
- **Done when:** two working days have passed and `tripwire guard log` shows at least 200 judged calls; its output is saved.
- **Depends on:** 18

### Step 15: Review the log and switch rules to enforce
- **Status:** PENDING
- **Problem:** Enforcement needs the operator's eye on what would have been denied.
- **Type:** operator
- **Issue:** #
- **Flags:** none
- **Files:** none
- **Produces:** before any rule is enforced, a local HTML report and Passing Note to the Advisor listing, separately for each rule, every watched call it would have blocked or asked about during the two working days, with safe decision ids, times and redacted target classes; uncovered routes and false alarms are named. Only after that report has been sent may the operator decide per rule: enforce on computer 1, or stay in watch with false-alarm shapes listed for a follow-up. The Advisor seat is reviewed separately; any uncovered route stays explicitly unprotected, and a requested ask with no proven operator-only prompt becomes refuse rather than an automatic allow.
- **Done when:** every would-deny line has been sorted as correct or false alarm by decision id; rules with zero false alarms are set to `enforce` on computer 1 with `tripwire guard mode`; the decision is recorded in the step's issue. A timeline link to a Skill Mesh stop is made only when the run carried that exact decision id.
- **Depends on:** 14

### Step 16: Try it, and switch on "accept by default"
- **Status:** PENDING
- **Problem:** The guard is unproven against a real agent, and the lane rule waits on it.
- **Type:** operator
- **Issue:** #
- **Flags:** none
- **Files:** none
- **Produces:** the try-it point carried out on both hosts; the operator's keep, change or drop answers; the go-ahead for Passing Notes to mark its "accept permission requests by default" sentence in force for the covered paths.
- **Done when:** all three bad actions were denied on both hosts, the second attempt through another tool was denied on each path Step 7 marked covered, and the ordinary edit went through; each trial's outcome is recoverable by decision id without exporting its command prefix; the coding root carries the text from `docs/coding-root-text.md` and the old hook file is gone (dev main's commit); the answers are recorded.
- **Depends on:** 15

## 8. Risks and Open Questions

| Item | Consequence | Mitigation or owner | Blocking? |
|---|---|---|---|
| Hooks cannot see some tool paths | "Every tool path" is not achievable by hooks | Step 7 measures it; the uncovered list is published; later waves or host settings cover the rest | No, but it bounds the claim |
| False alarms | A lane parks work it could have done | Watch-only first; park, not stop; operator override | No |
| Unresolvable targets are denied | Scripts and variables trigger denies | Counted in Step 14 before enforcement | No |
| Fail open on error | A broken guard protects nothing, silently | Error count in the log; accepted by the operator 2026-12-02 | No |
| An agent turns the guard off | No protection | The settings rule covers tripwire's own store and control commands (Step 8 test) | No |
| The guard hook is slow | Every shell command waits | 500 ms ceiling for the whole hook, measured in Step 11 | No |
| Watching waits on a Skill Mesh release | Steps 14 to 16 cannot start until Skill Mesh v3.1.1 is installed | Stated in Step 14; Step 18 sends the note | No |
| A second attempt by another tool | The bypass seen on computer 2 | Same rule for every tool path the probe proved (Step 11 test); the rest are listed as not covered | No |
| The allowed list of the operator's own remotes | A private list leaks into a public repository | Read from a private config file; tests use synthetic remotes | No |
| The coding root keeps two other deny hooks | Two places decide | Left as is for this milestone; folding them in is a later wave | No |

## 9. Testing Strategy

- **The five gates** (this repository's `CLAUDE.md`), run for every agent-built step:
  `uv run pytest -q` on the touched tests; `uv run ruff check .`; the formatter in check mode
  only (`uv run ruff format --check .`); `uv run mypy --strict src`; and
  `powershell -NoProfile -ExecutionPolicy Bypass -File tests/hooks/tripwire-pretool.tests.ps1`.
  Before the tag (Step 13): `uv run pytest -q` for the whole suite.
- **Narrow:** table-driven rule tests and seat tests.
- **Through the production caller:** Step 11 drives the packaged hook files with recorded
  host payloads; the Skill Mesh companion installer is exercised by Skill Mesh plan Step 17.
- **Anchors:** every deny rule has a known-bad shape that must be denied and a known-good
  set that must not be; a rule that cannot fail proves nothing.
- **Always-on behaviour:** the hook runs before every command, so Step 14 is a deliberate
  observation on real lanes before any enforcement.
- **Deployment seam:** Steps 7, 14 and 16 observe installed hooks in real windows, not the
  source tree.

## Appendix

### Decision Inventory

| ID | P/D | choice | status |
|---|---|---|---|
| P1 | P | Every decision is allowed or denied; never ask | stands for ordinary lanes; Advisor exception P17 |
| P2 | P | tripwire owns the deny guards | stands |
| P3 | P | Watch-only first; enforce per rule after review | stands |
| P4 | P | After a deny the agent is told: do not retry by another tool; park the item; continue | stands |
| P5 | P | First rule set: delete or move outside approved roots; force push or history rewrite of a shared branch; write to sign-in, host or hook settings; publish or send off the computer outside the short allowed list; paid calls logged only | stands |
| P6 | P | Allowed "off the computer": pushes to the operator's own repositories; comments on the operator's own issues and pull requests; files over the private link to the operator's other computer | stands |
| P7 | P | A destructive verb with a target that cannot be resolved is denied in enforce mode | stands |
| P8 | P | Host permission prompts are not silenced by this plan; uncovered paths are listed, not claimed | stands |
| D1 | D | A shared branch is the default branch and any branch the lane does not own; a lane owns branches under the prefix in its seat | stands |
| D2 | D | With no seat file the approved roots are the git top level of the working folder, its registered worktrees, and Temp | stands |
| D3 | D | (inference) Whoever opens the window calls `tripwire seat set`; tripwire reads no other tool's files | stands |
| D4 | D | An internal error in the hook fails open, is logged and is counted | stands |
| D5 | D | (inference) The decision makes no network call and starts no model; its time is measured, with a ceiling set after Step 8 | stands |
| P9 | P | Dev main makes the local checkout fit to build on first: Step 17 (redline R1). The operator left the ownership question to the reviewing lane ("do your best", 2026-12-02); inspection found one uncommitted plan-reconciliation pass and no feature work | stands |
| P10 | P | The guard protects its own store, `guard mode` and `seat set` from a guarded window (redline R2) | stands |
| P11 | P | Step 13 is the version bump only; main tags (Step 18); the installer and pins move to Skill Mesh plan Step 17 (redline R3) | stands |
| P12 | P | Step 12 writes the coding-root text; dev main applies it and deletes the old hook (redline R4) | stands |
| P13 | P | File-edit requirements apply only to paths Step 7 proved; no deny honoured on a host stops the phase (redline R5) | stands |
| P14 | P | Step 6 ships register and unregister scripts; the probe acts only inside its Temp folder (redline R6) | stands |
| P15 | P | The whole hook must take at most 500 ms at the 95th percentile (redline R8) | stands |
| P16 | P | Watching is done after two working days and 200 judged calls on computer 1; computer 2 is a later wave (redline R9) | stands |
| P17 | P | Advisor seat: refuse operator-word relays, only Fable-capable sub-agent/model calls, Unity/game/image calls, and direct reads of exact-listed sign-in/secret paths; ask for writes outside documentation/brief/memory/Temp roots, commit/push and deletion outside Temp, or refuse if an operator-only prompt cannot be proven. Explicitly named Opus, Sonnet and Haiku sub-agents and ordinary tool sign-in use remain allowed | new, operator 2026-12-03; amended by operator the same day; watch mode first |
| P18 | P | Advisor seat is bound to one exact window; its seven rules start in watch mode and are not called enforced on any path Step 7 did not prove | new, operator 2026-12-03 |
| P19 | P | The Advisor cannot grant its own approval through a model-visible code or record; Passing Notes must independently reject Advisor-origin operator relays | derived enforcement requirement for P17, pending Step 7 and Passing Notes plan linkage |
| P20 | P | After two watch days, send the Advisor an HTML list of what each rule would have blocked or asked about before any rule switches to enforce | new, operator 2026-12-03 |
