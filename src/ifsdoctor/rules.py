"""QNX buildfile diagnostics. Codes and severities are a public contract."""
from __future__ import annotations

import posixpath
import re
import shlex
from bisect import bisect_left
from typing import Mapping

from .model import Analysis, Attribute, Finding

# Bound retained diagnostic text independently of input/expansion budgets.
# Many findings can repeat one long target or inherited attribute value.
MAX_DIAGNOSTIC_CHARS = 8 * 1024 * 1024
MAX_DIAGNOSTICS = 20_000

# Public diagnostic metadata: explain, SARIF and rule emission share this table.
# Image-size summary data is deliberately not a finding.
RULE_INFO = {
    "W001": {"severity": "warning", "title": "Unknown buildfile attribute",
             "rationale": "Unknown attribute names often indicate spelling errors. Check the name against KNOWN_ATTRIBUTES and the mkifs reference."},
    "E001": {"severity": "error", "title": "Required host payload not found",
             "rationale": "A required host file or directory cannot be resolved. Missing payload prevents the image from being built; check the host path and search roots."},
    "I002": {"severity": "info", "title": "Optional host payload not found",
             "rationale": "An unresolved payload with effective +optional is skipped by mkifs. This records the intentional omission so partial image contents remain visible."},
    "E003": {"severity": "error", "title": "Duplicate image target",
             "rationale": "Multiple flattened entries use the same image target, making image contents ambiguous. Remove the duplicate or explicitly enable +dupignore on the later entry."},
    "E004": {"severity": "error", "title": "No bootstrap defined",
             "rationale": "No entry carries virtual= or physical=. A bootstrap must be defined to initialize the image."},
    "E005": {"severity": "error", "title": "Bootstrap does not start procnto",
             "rationale": "The inline bootstrap has no program whose basename starts with procnto. The process manager is required for normal system startup."},
    "W006": {"severity": "warning", "title": "First bootstrap program is not startup",
             "rationale": "The first bootstrap program normally initializes the hardware and has a basename starting with startup. Different ordering merits review."},
    "W007": {"severity": "warning", "title": "No startup script in image",
             "rationale": "No entry has effective +script. Startup actions may be missing from the image."},
    "E008": {"severity": "error", "title": "Startup script program absent from image",
             "rationale": "An inline +script invokes a program absent from image targets and basenames and not recognized as a builtin. This is likely to fail during startup."},
    "W009": {"severity": "warning", "title": "Undefined buildfile variable",
             "rationale": "An undefined parse-time variable expands to an empty string and can silently change paths or attributes. Define it in the environment or with --define."},
    "E010": {"severity": "error", "title": "Invalid attribute value",
             "rationale": "An attribute fails the supported value validation. Correct malformed configuration before building the image."},
    "W011": {"severity": "warning", "title": "Setuid or setgid permissions",
             "rationale": "Declared permissions enable setuid or setgid. Review whether the payload needs these privileges and whether its owner uid is appropriate."},
    "W012": {"severity": "warning", "title": "World-writable boot or executable payload",
             "rationale": "An executable or a file under /proc/boot is declared world-writable. Writable boot payload or executable content merits a security review."},
    "W013": {"severity": "warning", "title": "Link destination absent from image",
             "rationale": "The link destination does not match an image target after resolving relative paths against the link directory. The link may be unusable at runtime."},
    "W014": {"severity": "warning", "title": "Large raw payload",
             "rationale": "A payload with effective +raw exceeds 1 MiB after size estimation. Retained unstripped content can dominate image size."},
    "W015": {"severity": "warning", "title": "Large uncompressed bootstrap content",
             "rationale": "Inline bootstrap content is at least 4096 UTF-8 bytes without compression enabled. This is only a boot-block growth proxy, not a measurement of referenced bootstrap binaries."},
    "I017": {"severity": "info", "title": "Directory expansion capped",
             "rationale": "Directory expansion stops after 10,000 retained files to bound analysis resources. The resulting file list and image-size estimate are partial."},
}

VALUE_ATTRIBUTES = frozenset('autoso cd chain cksum dperms drop filter gid image keepsection linker module mount mtime pagesizes perms phys_align physical prefix ram search sha256 sha512 type uid virtual code data'.split())
BOOLEAN_ATTRIBUTES = frozenset('autolink big_pages bigendian dupignore followlink include keeplinked optional page_align raw script'.split())
KNOWN_ATTRIBUTES = VALUE_ATTRIBUTES | BOOLEAN_ATTRIBUTES | {"compress", "ifs_csa"}
BUILTINS = frozenset('reopen waitfor display_msg procmgr_symlink on umask cd export echo set unset exec'.split())


def enabled(attrs: dict[str, Attribute], name: str) -> bool:
    return name in attrs and attrs[name].enabled


def programs(content: str):
    """Yield the first executable token after script modifiers and assignments."""
    # The parser canonicalizes physical CR/CRLF newlines. Unicode separators
    # and vertical tabs within a command must not invent extra invocations.
    for line in content.split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        modifier_end = 0
        while modifier_end < len(line) and line[modifier_end] == "[":
            end = line.find("]", modifier_end)
            if end < 0:
                break
            modifier_end = end + 1
            while modifier_end < len(line) and line[modifier_end].isspace():
                modifier_end += 1
        line = line[modifier_end:]

        def shell_tokens():
            lexer = shlex.shlex(line, posix=True)
            lexer.whitespace_split = True
            lexer.commenters = ""
            return lexer

        # Validate the whole line to retain shlex.split's behavior: malformed
        # quoting falls back to whitespace splitting. Keep only the first
        # non-assignment token instead of building a list of every token.
        command = None
        found_command = False
        try:
            for token in shell_tokens():
                if not found_command and not re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', token):
                    found_command = True
                    command = token.rstrip("&")
        except ValueError:
            command = None
            for token in _whitespace_tokens(line):
                if not re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', token):
                    command = token.rstrip("&")
                    break
        if command:
            yield command


def _whitespace_tokens(text: str):
    """Yield str.split()-style tokens without allocating a full token list."""
    start = None
    for index, char in enumerate(text):
        if char.isspace():
            if start is not None:
                yield text[start:index]
                start = None
        elif start is None:
            start = index
    if start is not None:
        yield text[start:]


def _absolute_program_present(reversed_targets, program: str) -> bool:
    """Check the documented absolute-program suffix rule in logarithmic time.

    Reversing targets turns ``target.endswith(program)`` into a prefix lookup.
    Script input is attacker-controlled and can contain many distinct absolute
    commands; scanning every flattened target for each command made E008
    quadratic in otherwise bounded input.
    """
    suffix = posixpath.normpath(program)[::-1]
    index = bisect_left(reversed_targets, suffix)
    return index < len(reversed_targets) and reversed_targets[index].startswith(suffix)


def _valid(attr: Attribute) -> bool:
    name, value = attr.name, attr.value
    if name in VALUE_ATTRIBUTES and value is None:
        return False
    if name in {"uid", "gid"}:
        if not value:
            return False
        if value == "*":  # mkifs: take the id from the host file
            return True
        if re.fullmatch(r'[0-9]+', value):
            decimal = value.lstrip('0') or '0'
            return len(decimal) <= 5 and int(decimal) <= 65535
        return bool(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', value))
    if name in {"perms", "dperms"}:
        # mkifs accepts three forms: an octal number, "*" (use the host
        # file's permissions), or comma-separated symbolic clauses
        # [who] op perms with who in [ugoa], op in [-=+], perms in [rwxsgt].
        if not value:
            return False
        if value == "*" or re.fullmatch(r'0?[0-7]{3,4}', value):
            return True
        return bool(re.fullmatch(r'[ugoa]*[-=+][rwxsgt]+(,[ugoa]*[-=+][rwxsgt]+)*', value))
    if name == "type":
        return value in {"file", "link", "dir", "fifo", "sock", "chr", "blk"}
    if name in {"sha256", "sha512"}:
        return bool(value and re.fullmatch(r'[0-9a-fA-F]{%d}' % (64 if name == "sha256" else 128), value))
    if name == "virtual":
        return bool(value)
    return True


def run_rules(analysis: Analysis, *, env: Mapping[str, str] | None = None,
              searched: Mapping[int, list[str]] | None = None,
              extra: tuple[Finding, ...] | list[Finding] = ()) -> list[Finding]:
    env = {} if env is None else env
    searched = {} if searched is None else searched
    findings = list(extra)
    diagnostic_chars = sum(len(f.message) for f in findings)
    if diagnostic_chars > MAX_DIAGNOSTIC_CHARS:
        raise ValueError("diagnostic text limit exceeded")
    if len(findings) > MAX_DIAGNOSTICS:
        raise ValueError("diagnostic count limit exceeded")

    def add(code, entry, message, line=None):
        nonlocal diagnostic_chars
        source_line = line if line is not None else entry.line if entry is not None else None
        target = entry.target if entry is not None else None
        # Charge before constructing a location prefix or retaining a message.
        # An entry's target can be megabytes long and reused by many findings.
        label = f"line {source_line}" if source_line is not None else ""
        location_chars = 0
        if label:
            location_chars = len(label) + 2
            if target is not None:
                location_chars += 1 + len(target)
        diagnostic_chars += location_chars + len(message)
        if diagnostic_chars > MAX_DIAGNOSTIC_CHARS:
            raise ValueError("diagnostic text limit exceeded")
        if len(findings) >= MAX_DIAGNOSTICS:
            raise ValueError("diagnostic count limit exceeded")
        location = label + (f" {target}" if target is not None else "") + ": " if label else ""
        findings.append(Finding(code, RULE_INFO[code]["severity"], source_line, target, location + message))

    entries = analysis.parsed.entries
    attrs_seen = set()
    assignments = [(a, e) for e in entries for a in e.attrs.values()]
    assignments += [(a, None) for a in getattr(analysis.parsed, "_attribute_assignments", [])]
    for attr, entry in assignments:
        key = (attr.name, attr.value, attr.enabled, attr.conditional, attr.line)
        if key in attrs_seen:
            continue
        attrs_seen.add(key)
        if attr.name not in KNOWN_ATTRIBUTES:
            add("W001", entry, f"unknown attribute '{attr.name}'", attr.line)
        elif not _valid(attr):
            add("E010", entry, f"invalid {attr.name} value (omitted)", attr.line)
    seen_vars = set()
    for name, line in analysis.parsed.variables_used:
        if name not in env and name not in seen_vars:
            add("W009", None, f"undefined variable ${name}", line)
            seen_vars.add(name)
    boots = [e for e in entries if "virtual" in e.attrs or "physical" in e.attrs]
    if not boots:
        add("E004", None, "no virtual= or physical= bootstrap defined")
    for entry in boots:
        if entry.kind != "inline":
            continue
        progs = list(programs(entry.inline_content or ""))
        if not any(posixpath.basename(p).startswith("procnto") for p in progs):
            add("E005", entry, "bootstrap does not start procnto")
        if progs and not posixpath.basename(progs[0]).startswith("startup"):
            add("W006", entry, "first bootstrap program is not startup")
        if len((entry.inline_content or "").encode("utf-8")) >= 4096 and not enabled(entry.attrs, "compress"):
            add("W015", entry, "uncompressed bootstrap inline content is at least 4096 bytes (proxy)")
    if not any(enabled(e.attrs, "script") for e in entries):
        add("W007", None, "no +script startup script in image")
    targets = {posixpath.normpath(r.entry.target) for r in analysis.flat}
    reversed_targets = sorted(target[::-1] for target in targets)
    basenames = {posixpath.basename(t) for t in targets}
    seen_targets = set()
    for resolved in analysis.flat:
        entry = resolved.entry
        target = posixpath.normpath(entry.target)
        if target in seen_targets and not enabled(entry.attrs, "dupignore"):
            add("E003", entry, f"duplicate image target '{entry.target}'")
        seen_targets.add(target)
        if entry.kind in {"file", "dir"} and resolved.host_path is None:
            optional = enabled(entry.attrs, "optional")
            paths = ", ".join(searched.get(id(entry), [])) or "none"
            add("I002" if optional else "E001", entry,
                f"host file '{entry.host}' not found (searched: {paths})")
        if enabled(entry.attrs, "script") and entry.kind == "inline":
            for program in programs(entry.inline_content or ""):
                if program in BUILTINS:
                    continue
                norm = posixpath.normpath(program)
                if "/" in program:
                    present = norm in targets or (
                        program.startswith("/") and _absolute_program_present(reversed_targets, program)
                    )
                else:
                    present = program in basenames
                if not present:
                    add("E008", entry, f"script invokes '{program}' which is not in the image")
        perms_attr = entry.attrs.get("perms")
        # W011/W012 reason about the declared octal mode only (see
        # docs/RULES.md); "*"/symbolic perms are valid but have no static
        # octal value to inspect.
        if perms_attr and _valid(perms_attr) and re.fullmatch(r'0?[0-7]{3,4}', perms_attr.value or ''):
            perms = int(perms_attr.value, 8)
            if perms & 0o6000:
                uid = entry.attrs.get("uid")
                add("W011", entry, f"setuid/setgid permissions {perms_attr.value}; owner uid {uid.value if uid and _valid(uid) else '(omitted)' if uid else '0 (default)'}")
            if perms & 0o002 and ((entry.kind in {"file", "inline"} and perms & 0o111) or target.startswith("/proc/boot/")):
                add("W012", entry, f"world-writable executable or /proc/boot file ({perms_attr.value})")
        if entry.kind == "link":
            dest = entry.link_target or ""
            dest = posixpath.normpath(dest if dest.startswith("/") else posixpath.join(posixpath.dirname(target), dest))
            if dest not in targets:
                add("W013", entry, f"link destination '{entry.link_target}' is absent from image")
        if enabled(entry.attrs, "raw") and resolved.est_size is not None and resolved.est_size > 1024 * 1024:
            add("W014", entry, f"raw payload is {resolved.est_size} bytes (> 1 MiB)")
    return findings
