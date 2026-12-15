"""Small, ordered parser for the buildfile subset specified in SPEC.md."""
from __future__ import annotations

from bisect import bisect_right
from io import StringIO
import re
from typing import Mapping

from .model import Attribute, FileEntry, ParsedBuildfile

MAX_INPUT_CHARS = 4 * 1024 * 1024
MAX_EXPANDED_CHARS = 8 * 1024 * 1024
MAX_ENTRIES = 10000
MAX_ATTRIBUTES = 10000
MAX_EFFECTIVE_ATTRIBUTES = 100000
MAX_VARIABLE_USES = 200000
MAX_PHYSICAL_LINES = 200000

_VARIABLE = re.compile(r'\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))')


class BuildfileSyntaxError(ValueError):
    """A malformed buildfile, with its opening source line."""

    def __init__(self, message: str, line: int):
        self.line = line
        super().__init__(f"line {line}: {message}")


class _SourceLineMap:
    """Compact source-line mapping for a logical line and its continuations."""

    def __init__(self, runs, start=0, stop=None, *, ends=None):
        self._runs = tuple(runs)
        self._ends = tuple(end for end, _ in self._runs) if ends is None else ends
        self._start = start
        self._stop = self._ends[-1] if stop is None and self._ends else (stop or 0)

    @classmethod
    def from_fragments(cls, fragments, line_numbers):
        runs = []
        end = 0
        for fragment, line in zip(fragments, line_numbers):
            end += len(fragment)
            if fragment:
                runs.append((end, line))
        return cls(runs, stop=end)

    def __len__(self):
        return self._stop - self._start

    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(len(self))
            if step == 1:
                return _SourceLineMap(self._runs, self._start + start, self._start + stop, ends=self._ends)
            return [self[i] for i in range(start, stop, step)]
        if index < 0:
            index += len(self)
        if index < 0 or index >= len(self):
            raise IndexError("source-line index out of range")
        absolute = self._start + index
        run = bisect_right(self._ends, absolute)
        return self._runs[run][1]


def _outside_index(text: str, char: str) -> int:
    quoted = False
    escaped = False
    for i, c in enumerate(text):
        if escaped:
            escaped = False
            continue
        if c == "\\":
            escaped = True
        elif c == '"':
            quoted = not quoted
        elif c == char and not quoted:
            return i
    return -1


def _comment(text: str) -> str:
    quoted = False
    escaped = False
    for i, c in enumerate(text):
        if escaped:
            escaped = False
            continue
        if c == "\\":
            escaped = True
        elif c == '"':
            quoted = not quoted
        elif c == "#" and not quoted and (i == 0 or text[i - 1] in " \t"):
            return text[:i]
    return text


def _validate_quotes(text: str, line: int, lines=None) -> None:
    """Reject an unmatched quote before token decoding can hide it."""
    quoted_line = None
    escaped = False
    for index, char in enumerate(text):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            if quoted_line is None:
                quoted_line = lines[index] if lines else line
            else:
                quoted_line = None
    if quoted_line is not None:
        raise BuildfileSyntaxError("unterminated quoted value", quoted_line)


def _tokens(text: str):
    """Token spans, retaining quotes and escapes for decoding."""
    return re.finditer(r'(?:[^\s"\\]|\\.|"(?:[^"\\]|\\.)*")+', text)


def _expand(text: str, line: int, env, used, *, attribute=False, lines=None, budget=None) -> str:
    result = []
    size = 0
    def append(value):
        nonlocal size
        size += len(value)
        if budget is not None:
            budget[0] += len(value)
        if size > MAX_EXPANDED_CHARS or (budget is not None and budget[0] > MAX_EXPANDED_CHARS):
            raise BuildfileSyntaxError("expanded input limit exceeded", line)
        result.append(value)
    # Repeated identical variable references need not be decoded separately.
    # Keep source-mapped/budgeted parsing on the general path below.
    first = _VARIABLE.match(text)
    if budget is None and lines is None and first:
        token = first.group()
        count, remainder = divmod(len(text), len(token))
        if not remainder and text == token * count:
            name = first.group(1) or first.group(2)
            value = env.get(name, "")
            if count * len(value) > MAX_EXPANDED_CHARS:
                raise BuildfileSyntaxError("expanded input limit exceeded", line)
            used.extend([(name, line)] * count)
            return value * count
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            if nxt in '\\"$' or (attribute and nxt == "]"):
                append(nxt)
                i += 2
                continue
        if c == '"':
            i += 1
            continue
        if c == "$":
            # Match at position i without slicing: slicing copied the whole
            # remaining suffix per reference, making expansion quadratic.
            match = _VARIABLE.match(text, i)
            if match:
                name = match.group(1) or match.group(2)
                if budget is not None and len(used) >= MAX_VARIABLE_USES:
                    raise BuildfileSyntaxError("variable expansion count limit exceeded", line)
                used.append((name, lines[i] if lines else line))
                append(env.get(name, ""))
                i += len(match.group())
                continue
        append(c)
        i += 1
    return "".join(result)


def parse_buildfile(text: str, source_name: str = "<string>",
                    env: Mapping[str, str] | None = None) -> ParsedBuildfile:
    if len(text) > MAX_INPUT_CHARS:
        raise BuildfileSyntaxError("input limit exceeded", 1)
    budget = [0]
    # Normalize at the API boundary, including inline payloads and continuations.
    # Strip exactly one initial UTF-8 signature; later BOMs are literal content.
    text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    env = {} if env is None else env
    # Stream physical LF-delimited lines. Splitting the whole input first
    # amplifies newline-heavy files into millions of Python string objects.
    stream = StringIO(text)
    state = {}
    entries = []
    used = []
    assignments = []
    effective_count = 0
    physical_line = 0
    while True:
        physical = stream.readline()
        if not physical:
            break
        physical_line += 1
        if physical_line > MAX_PHYSICAL_LINES:
            raise BuildfileSyntaxError("physical line limit exceeded", physical_line)
        line = physical_line
        raw = physical[:-1] if physical.endswith("\n") else physical
        # Join before tokenizing, but never join inline payload lines.
        # A trailing backslash continues the line only when the trailing
        # backslash run is odd: an even run is escaped literal backslashes
        # (mkifs treats \\ as one literal backslash, not a continuation).
        fragments = [raw]
        fragment_lines = [line]
        while (len(fragments[-1]) - len(fragments[-1].rstrip("\\"))) % 2 == 1:
            fragments[-1] = fragments[-1][:-1]
            next_physical = stream.readline()
            if not next_physical:
                # A trailing continuation marker at EOF is a literal slash.
                fragments[-1] += "\\"
                break
            physical_line += 1
            if physical_line > MAX_PHYSICAL_LINES:
                raise BuildfileSyntaxError("physical line limit exceeded", physical_line)
            fragments.append(next_physical[:-1] if next_physical.endswith("\n") else next_physical)
            fragment_lines.append(physical_line)
        raw = "".join(fragments)
        source_lines = _SourceLineMap.from_fragments(fragments, fragment_lines)
        raw = _comment(raw)
        left = len(raw) - len(raw.lstrip())
        source_lines = source_lines[left:len(raw.rstrip())]
        raw = raw.strip()
        _validate_quotes(raw, line, source_lines)
        if not raw:
            continue
        local = []
        if raw.startswith("["):
            end = _outside_index(raw[1:], "]")
            if end < 0:
                raise BuildfileSyntaxError("unterminated attribute block", line)
            end += 1
            for match in _tokens(raw[1:end]):
                token = match.group()
                token_lines = source_lines[1 + match.start():1 + match.end()]
                attr_line = token_lines[0]
                conditional = token.startswith("?")
                if conditional:
                    token, token_lines = token[1:], token_lines[1:]
                enabled = not token.startswith("-")
                if token.startswith(("+", "-")):
                    token, token_lines = token[1:], token_lines[1:]
                name, sep, value = token.partition("=")
                attr = Attribute(name, _expand(value, attr_line, env, used, attribute=True,
                                               lines=token_lines[len(name) + 1:], budget=budget)
                                 if sep else None, enabled, conditional, attr_line)
                local.append(attr)
                assignments.append(attr)
                if len(assignments) > MAX_ATTRIBUTES:
                    raise BuildfileSyntaxError("attribute limit exceeded", line)
            remainder = raw[end + 1:]
            left = len(remainder) - len(remainder.lstrip())
            source_lines = source_lines[end + 1 + left:end + 1 + len(remainder.rstrip())]
            raw = remainder.strip()
        effective_count += len(state) + len(local)
        if effective_count > MAX_EFFECTIVE_ATTRIBUTES:
            raise BuildfileSyntaxError("effective attribute limit exceeded", line)
        effective = dict(state)
        for attr in local:
            if not attr.conditional or attr.name not in effective:
                effective[attr.name] = attr
        if not raw:
            state = effective
            continue
        split = _outside_index(raw, "=")
        if split >= 0:
            # Keep physical source locations through logical-line continuation.
            target_raw = raw[:split].rstrip()
            target = _expand(target_raw, line, env, used, lines=source_lines[:len(target_raw)], budget=budget)
            host_raw = raw[split + 1:].strip()
            host_start = split + 1 + len(raw[split + 1:]) - len(raw[split + 1:].lstrip())
            host = _expand(host_raw, line, env, used, lines=source_lines[host_start:], budget=budget)
        else:
            host_raw = raw
            host = _expand(raw, line, env, used, lines=source_lines, budget=budget)
            prefix = effective.get("prefix")
            prefix = prefix.value if prefix and prefix.value is not None else "/proc/boot"
            if host.startswith("/"):
                target = host
            else:
                # A reused prefix creates a fresh target for every entry. Charge
                # the derived text before concatenating, not just its assignment.
                prefix = prefix.rstrip("/")
                budget[0] += len(prefix) + 1 + len(host)
                if budget[0] > MAX_EXPANDED_CHARS:
                    raise BuildfileSyntaxError("expanded input limit exceeded", line)
                target = prefix + "/" + host
        kind, content, dest = "file", None, None
        if split >= 0 and host_raw == "{":
            kind, host = "inline", None
            parts = []
            while True:
                inline_line = stream.readline()
                if not inline_line:
                    break
                physical_line += 1
                if physical_line > MAX_PHYSICAL_LINES:
                    raise BuildfileSyntaxError("physical line limit exceeded", physical_line)
                has_newline = inline_line.endswith("\n")
                inline_text = inline_line[:-1] if has_newline else inline_line
                if inline_text.strip() == "}":
                    break
                parts.append(re.sub(r'\\([}\\])', r'\1', inline_text) + ("\n" if has_newline else ""))
            if not inline_line:
                raise BuildfileSyntaxError("unterminated inline file", line)
            content = "".join(parts)
        elif split >= 0 and effective.get("type") and effective["type"].value == "link":
            kind, dest = "link", host
        if len(entries) >= MAX_ENTRIES:
            raise BuildfileSyntaxError("entry limit exceeded", line)
        entries.append(FileEntry(target, host, kind, content, dest, effective, line, []))
    parsed = ParsedBuildfile(entries, used, source_name)
    # Keep assignments that never reach an entry available for linting too.
    parsed._attribute_assignments = assignments
    return parsed
