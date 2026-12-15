"""Command-line interface; all diagnostics are also usable through the API."""
from __future__ import annotations

import argparse
import math
import os
import re
import sys
import stat

from . import __version__
from .analyze import analyze
from .diff import compare_analyses, render_diff_json, render_diff_text
from .parser import BuildfileSyntaxError, parse_buildfile, MAX_INPUT_CHARS
from .report import render_finding, render_json, render_sarif, render_text, summary, _clean_text
from .rules import RULE_INFO


class SafeArgumentParser(argparse.ArgumentParser):
    """Keep hostile command-line values from controlling terminal output."""

    def _check_value(self, action, value):
        # argparse normally includes repr(value) in choice errors. Options
        # and even misplaced positionals may contain credentials or CI paths.
        if action.choices is not None and value not in action.choices:
            choices = ", ".join(map(str, action.choices))
            raise argparse.ArgumentError(action, f"invalid choice (choose from {choices})")

    def error(self, message):
        # These argparse templates reflect raw argv, bypassing type validators.
        # Retain the error category and known option names, never supplied data.
        if message.startswith("unrecognized arguments:"):
            message = "unrecognized arguments"
        elif message.startswith("ambiguous option:"):
            message = "ambiguous option; use a full option name"
        elif "ignored explicit argument" in message:
            message = message.split("ignored explicit argument", 1)[0] + "ignored explicit argument"
        super().error(message)

    def _print_message(self, message, file=None):
        if message and (file is None or file is sys.stderr):
            message = _clean_text(message)
        super()._print_message(message, file)


def _emit(output: str) -> None:
    """Write output, tolerating a consumer that closes the pipe early.

    Without this, `ifsdoctor report big.build | head -c 1` dies with a
    BrokenPipeError traceback. Redirecting stdout to devnull also keeps the
    interpreter's shutdown flush from re-raising it.
    """
    try:
        print(output, end="")
        sys.stdout.flush()
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass


def _error_detail(exc: Exception) -> str:
    """Return an input-error detail without echoing attacker-controlled paths.

    ``OSError.__str__`` includes the pathname supplied to the failing syscall.
    Buildfile paths and search roots are untrusted input in CI, so forwarding
    that string to stderr can disclose host layout (and can also reintroduce
    terminal-control text through an unusual filename).  The errno text is
    sufficient to explain the failure; parser and validation errors retain
    their existing, path-free details.
    """
    if isinstance(exc, OSError):
        reason = exc.strerror or "input I/O error"
        # A lone dash is the conventional literal filename in this CLI, and
        # retaining it keeps the usage error actionable without exposing a
        # caller's filesystem layout.
        if exc.filename in ("-", b"-"):
            return f"{reason}: '-'"
        return reason
    if isinstance(exc, UnicodeDecodeError):
        return "invalid utf-8 decode"
    return str(exc)


def _ratio(value):
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("compress ratio must be a number")
    if not math.isfinite(number) or number < 0:
        raise argparse.ArgumentTypeError("compress ratio must be finite and non-negative")
    return number


def main(argv=None) -> int:
    parser = SafeArgumentParser(prog="ifsdoctor", description="Pre-flight QNX 8.0 mkifs buildfiles")
    parser.add_argument("--version", action="version", version=__version__)
    subs = parser.add_subparsers(dest="command", required=True, parser_class=SafeArgumentParser)
    explain = subs.add_parser("explain", help="Explain a diagnostic code")
    explain.add_argument("code")
    for command in ("check", "report", "diff"):
        sub = subs.add_parser(command)
        if command == "diff":
            sub.add_argument("old_buildfile", metavar="OLD.build")
            sub.add_argument("new_buildfile", metavar="NEW.build")
        else:
            sub.add_argument("buildfile")
        sub.add_argument("--root", action="append", default=[], metavar="DIR")
        sub.add_argument("--processor", metavar="CPU")
        sub.add_argument("--define", action="append", default=[], metavar="NAME=VALUE")
        formats = ("text", "json") if command == "diff" else ("text", "json", "sarif")
        sub.add_argument("--format", choices=formats, default="text")
        sub.add_argument("--fail-on", choices=("error", "warning", "info", "never"), default="error")
        sub.add_argument("--compress-ratio", type=_ratio, default=0.55)
        # Resolve the default inside analyze_file's guarded input path.
        # Eager getcwd() fails before argument parsing in a deleted cwd,
        # even when a valid absolute --cwd was supplied.
        sub.add_argument("--cwd", default=None, metavar="DIR")
    args = parser.parse_args(argv)
    if args.command == "explain":
        code = args.code.upper()
        if code not in RULE_INFO:
            # Keep useful, bounded diagnostic identifiers (e.g. E999), but
            # never reflect arbitrary explain input or terminal-control text.
            label = f" {code!r}" if re.fullmatch(r"[EWI][0-9]{3}", code) else ""
            print(f"ifsdoctor: unknown code{label}; valid codes: {', '.join(sorted(RULE_INFO))}",
                  file=sys.stderr)
            return 2
        info = RULE_INFO[code]
        print(f"{code} ({info['severity']}): {info['title']}\n{info['rationale']}")
        return 0
    # Only documented SDK lookup variables cross the CLI trust boundary.
    # Other build variables must be explicitly supplied with --define.
    env = {name: os.environ[name] for name in ("QNX_TARGET", "MKIFS_PATH", "PROCESSOR")
           if name in os.environ}
    for definition in args.define:
        name, sep, value = definition.partition("=")
        if not sep or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name):
            # Definitions often carry credentials. Do not reflect the full
            # argument into stderr when the name or shape is invalid.
            parser.error("invalid --define; expected NAME=VALUE")
        env[name] = value
    def analyze_file(buildfile):
        # Open nonblocking, then inspect the opened descriptor to avoid a
        # stat/open race that could otherwise turn a checked path into a FIFO.
        # The bounded read also limits files that grow while they are read.
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(buildfile, flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("buildfile must be a regular UTF-8 text file")
            with os.fdopen(fd, "rb") as stream:
                fd = -1
                data = stream.read(MAX_INPUT_CHARS + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        if len(data) > MAX_INPUT_CHARS:
            raise ValueError("input limit exceeded")
        if b"\x00" in data:
            raise ValueError("binary IFS images are unsupported; provide a mkifs buildfile")
        text = data.decode("utf-8", errors="strict")
        parsed = parse_buildfile(text, buildfile, env=env)
        return analyze(parsed, roots=args.root, processor=args.processor, cwd=args.cwd,
                       env=env, compress_ratio=args.compress_ratio)

    try:
        if args.command == "diff":
            comparison = compare_analyses(analyze_file(args.old_buildfile), analyze_file(args.new_buildfile))
            output = render_diff_json(comparison) if args.format == "json" else render_diff_text(comparison)
            _emit(output)
            return 0
        result = analyze_file(args.buildfile)
    except (OSError, UnicodeDecodeError, BuildfileSyntaxError, ValueError) as exc:
        print(f"ifsdoctor: {_clean_text(_error_detail(exc))}", file=sys.stderr)
        return 2
    if args.format == "json":
        output = render_json(result)
    elif args.format == "sarif":
        output = render_sarif(result)
    elif args.command == "report":
        output = render_text(result, show_files=True)
    else:
        s = summary(result)
        lines = [render_finding(f) for f in result.findings]
        lines.append(f"findings: {s['errors']} errors, {s['warnings']} warnings, {s['infos']} infos; estimated image size {result.total_bytes} bytes across {len(result.flat)} files")
        output = "\n".join(lines) + "\n"
    _emit(output)
    ranks = {"error": 3, "warning": 2, "info": 1, "never": 4}
    return int(any(ranks[f.severity] >= ranks[args.fail_on] for f in result.findings))
