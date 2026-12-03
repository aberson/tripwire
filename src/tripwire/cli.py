"""argparse entry point for tripwire.

Exposes three subcommands and a version flag:

* ``tripwire check [--root <path>] [--json]`` -- workspace preflight
* ``tripwire command explain [--json] -- <command>`` -- command-text risk
* ``tripwire hook path --host claude`` -- prints the absolute path of the
  packaged host hook (for an installer to copy and register)
* ``tripwire --version`` -- the install health check

``check`` is wired to the read-only workspace probes as of build step 2: it
resolves the target root per ``docs/plans/master_plan.md`` section 6 (enclosing git root of
cwd, or ``--root``; no enclosing repository is invalid input -> exit 2), runs
the workspace probes for rules 1-6, and renders a text or ``--json`` report.
``command explain`` is wired to the command classifier as of build step 3: it
joins the text after ``--``, classifies it against the command-evaluator rules
(2, 7, 8, 9, 10), and renders a text or ``--json`` report. Empty or unparseable
command text is invalid input (exit 2, at the CLI boundary); a parsed command
that matches no documented risky pattern is reported as "no known risky pattern"
and never as a safety endorsement (plan section 8, "False assurance").
"""

from __future__ import annotations

import argparse
import os
import sys
import unicodedata
from collections.abc import Sequence

from tripwire import __version__
from tripwire.command import classify
from tripwire.hook_assets import HOOK_FILES, HookNotFoundError, hook_path
from tripwire.models import ExitCode, Report, exit_code_for
from tripwire.workspace import GitTimeout, resolve_target, run_workspace_probes

#: Unicode general categories treated as unsafe to echo raw in the text report:
#: control (``Cc`` -- C0/DEL/C1), format (``Cf`` -- zero-width / BiDi overrides,
#: the Trojan-source vector), and the Unicode line/paragraph separators (``Zl`` --
#: U+2028, ``Zp`` -- U+2029) which start a new visual line and so enable the same
#: log-spoofing / line-injection as a raw newline. Escaped to a visible ``\xNN``
#: so evidence is preserved without being interpreted by the terminal.
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})


def build_parser() -> argparse.ArgumentParser:
    """Construct the full argument parser (top-level + nested subcommands)."""
    parser = argparse.ArgumentParser(
        prog="tripwire",
        description=(
            "Local-first preflight checks that turn known workspace failure "
            "modes into evidence-bearing findings."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"tripwire {__version__}",
        help="Print the tripwire version and exit.",
    )
    subcommands = parser.add_subparsers(dest="command", metavar="<command>", required=True)

    check_parser = subcommands.add_parser(
        "check",
        help="Read-only workspace/session preflight checks.",
        description=(
            "Probe the enclosing git root of the cwd (or --root) for known workspace failure modes."
        ),
    )
    check_parser.add_argument(
        "--root",
        metavar="<path>",
        default=None,
        help="Target root to probe (default: the enclosing git root of the cwd).",
    )
    check_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the report as JSON instead of text.",
    )
    check_parser.set_defaults(handler=_handle_check)

    command_parser = subcommands.add_parser(
        "command",
        help="Command-text risk explanation.",
        description="Classify proposed command text for known risky shapes.",
    )
    command_actions = command_parser.add_subparsers(
        dest="action", metavar="<action>", required=True
    )
    explain_parser = command_actions.add_parser(
        "explain",
        help="Explain the risk in proposed command text.",
        description=(
            "Classify the command text that follows '--'. Everything after the "
            "'--' separator is treated as the command to explain, not as "
            "tripwire options."
        ),
    )
    explain_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the report as JSON instead of text.",
    )
    explain_parser.add_argument(
        "command_text",
        nargs="*",
        metavar="-- <command>",
        help="The proposed command, given after a '--' separator.",
    )
    explain_parser.set_defaults(handler=_handle_command_explain)

    hook_parser = subcommands.add_parser(
        "hook",
        help="Locate the host hook files packaged with tripwire.",
        description="Locate the host hook files packaged with tripwire.",
    )
    hook_actions = hook_parser.add_subparsers(dest="action", metavar="<action>", required=True)
    path_parser = hook_actions.add_parser(
        "path",
        help="Print the absolute path of a packaged hook file.",
        description=(
            "Print the absolute installed path of the hook file for --host, one line, "
            "so an installer can copy and register it."
        ),
    )
    path_parser.add_argument(
        "--host",
        required=True,
        choices=sorted(HOOK_FILES),
        help="Agent host whose hook to locate.",
    )
    path_parser.set_defaults(handler=_handle_hook_path)

    return parser


def _handle_check(args: argparse.Namespace) -> int:
    """``check`` handler: resolve the target root, run workspace probes, report.

    Target-root resolution follows ``docs/plans/master_plan.md`` section 6: the enclosing
    git root of ``--root`` (or the cwd) is probed; no enclosing repository is
    invalid input and returns exit 2, never a heuristic fallback.
    """
    start = os.path.abspath(args.root) if args.root is not None else os.getcwd()
    try:
        target = resolve_target(start)
    except GitTimeout:
        sys.stderr.write(
            "tripwire: git did not respond within the timeout while resolving the target "
            "root; evaluation is incomplete (exit 2), never treated as a clean pass\n"
        )
        return int(ExitCode.INVALID)
    if target is None:
        sys.stderr.write(
            f"tripwire: no enclosing git repository at {start!r} and no valid --root; "
            "nothing to check (invalid input, exit 2)\n"
        )
        return int(ExitCode.INVALID)
    report = Report(target=target, findings=run_workspace_probes(target))
    _emit(report, as_json=bool(args.json))
    return int(exit_code_for(report))


def _handle_command_explain(args: argparse.Namespace) -> int:
    """``command explain`` handler: classify the trailing command text, report.

    The text after ``--`` is joined and classified against the command-evaluator
    rules. Empty or unparseable input is invalid input (exit 2, at this boundary,
    mirroring ``check``); a parsed command with no risky match is rendered with a
    non-endorsing note so a no-finding result never reads as a safety guarantee
    (plan section 8).
    """
    command_text = " ".join(args.command_text)
    result = classify(command_text)
    if result.invalid_reason is not None:
        sys.stderr.write(f"tripwire: {result.invalid_reason} (invalid input, exit 2)\n")
        return int(ExitCode.INVALID)
    report = Report(
        target=command_text,
        findings=list(result.findings),
        shell=result.shell,
        unwrapped=result.unwrapped,
        inner_command=result.inner_command,
    )
    _emit(
        report,
        as_json=bool(args.json),
        empty_note=(
            "no known risky pattern matched (tripwire flags only documented "
            "high-confidence patterns; this is not a safety guarantee)"
        ),
    )
    return int(exit_code_for(report))


def _handle_hook_path(args: argparse.Namespace) -> int:
    """``hook path`` handler: print the packaged hook's absolute path.

    A missing hook file means a broken install: it is reported on stderr and
    returns exit 2 (incomplete), never an empty or guessed path.
    """
    try:
        path = hook_path(str(args.host))
    except HookNotFoundError as exc:
        sys.stderr.write(f"tripwire: {exc} (exit 2)\n")
        return int(ExitCode.INVALID)
    # An installer reads this line through a pipe, where Windows defaults stdout
    # to the ANSI code page; write UTF-8 bytes so a non-ANSI profile path cannot
    # raise UnicodeEncodeError.
    _write_utf8_line(str(path))
    return int(ExitCode.OK)


def _write_utf8_line(text: str) -> None:
    """Write ``text`` plus a newline to stdout as UTF-8, whatever its encoding."""
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is None:
        # Text-only stream (e.g. pytest capsys): it accepts any str.
        sys.stdout.write(text + "\n")
        return
    sys.stdout.flush()
    buffer.write((text + "\n").encode("utf-8"))
    buffer.flush()


def _emit(report: Report, *, as_json: bool, empty_note: str | None = None) -> None:
    """Render a report to stdout as JSON or human-readable text.

    ``empty_note`` overrides the text rendered for a zero-finding report (used by
    ``command explain`` so an empty result is not mistaken for an endorsement).
    """
    if as_json:
        print(report.to_json(indent=2))
    else:
        print(_render_text(report, empty_note=empty_note))


def _sanitize(text: str) -> str:
    """Escape control/non-printable characters in untrusted text for the text report.

    The classified command (``report.target``), each finding's ``observed``
    evidence, and its ``message`` (which now carries derived suggestion text)
    carry attacker-influenced tokens; a raw terminal escape, newline, or Unicode
    line separator echoed into the report is a terminal-injection / log-spoofing
    vector. Control (``Cc``), format (``Cf``) and line/paragraph-separator (``Zl``/
    ``Zp``) characters are rendered as visible ``\\xNN`` escapes so the evidence is
    preserved without being interpreted by the terminal. The JSON path serializes
    via ``json.dumps`` and is already safe, so it is left untouched.
    """
    return "".join(
        f"\\x{ord(ch):02x}" if unicodedata.category(ch) in _UNSAFE_CATEGORIES else ch for ch in text
    )


def _render_text(report: Report, *, empty_note: str | None = None) -> str:
    """Render a report as a compact, deterministic text block.

    Untrusted-derived fields (the classified ``target``, each finding's
    ``observed`` evidence, and its ``message`` -- which now folds in
    substitution-derived suggestion text) are passed through :func:`_sanitize`.
    The rule id, severity and registry-owned provenance are trusted enumerations
    and rendered as-is.
    """
    lines = [f"target: {_sanitize(report.target)}"]
    if report.unwrapped and report.inner_command is not None:
        lines.append(
            f"classified as {report.shell} (unwrapped from a PowerShell -Command wrapper): "
            f"{_sanitize(report.inner_command)}"
        )
    if not report.findings:
        lines.append(empty_note if empty_note is not None else "no findings")
        return "\n".join(lines)
    for finding in report.findings:
        lines.append(f"[{finding.severity}] {finding.rule_id}: {_sanitize(finding.message)}")
        lines.append(f"    observed: {_sanitize(finding.observed)}")
        lines.append(f"    provenance: {finding.provenance}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Returns the process exit code (see plan section 6)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = args.handler
    return int(handler(args))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
