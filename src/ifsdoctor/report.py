"""Stable text and JSON renderers."""
from __future__ import annotations

import json
import os
import re
from dataclasses import asdict
from pathlib import Path
from urllib.parse import quote_from_bytes

from . import __version__
from .model import Analysis
from .rules import RULE_INFO


def summary(analysis: Analysis) -> dict:
    return {"files": len(analysis.flat),
            "errors": sum(f.severity == "error" for f in analysis.findings),
            "warnings": sum(f.severity == "warning" for f in analysis.findings),
            "infos": sum(f.severity == "info" for f in analysis.findings),
            "image_bytes_est": analysis.total_bytes, "processor": analysis.processor}


_CONTROL_CHARS = re.compile(
    r'[\ud800-\udfff\x00-\x1f\x7f-\x9f\u00ad\u0600-\u0605\u061c\u06dd\u070f'
    r'\u0890\u0891\u08e2\u180e\u200b-\u200f\u2028-\u202e'
    r'\u2060-\u206f\ufeff\ufff9-\ufffb\U000110bd\U000110cd'
    r'\U00013430-\U0001343f\U0001bca0-\U0001bca3'
    r'\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f]'
)


def _clean_text(value) -> str:
    """Make an untrusted string safe for terminal text output.

    Filenames and messages can contain terminal controls, Unicode format
    characters and line/paragraph separators;
    emitted verbatim they forge report lines, break the file table and
    rewrite the terminal display. JSON/SARIF keep exact values (escaped by
    the serializer); only the text renderer sanitizes.
    """
    return _CONTROL_CHARS.sub('?', str(value))


def _json_dumps(value) -> str:
    # Keep readable Unicode, but escape isolated surrogates (including Linux
    # surrogateescape filenames) so the serialized document is valid UTF-8.
    output = json.dumps(value, ensure_ascii=False, indent=2)
    return re.sub(r'[\ud800-\udfff]', lambda m: f"\\u{ord(m.group()):04x}", output) + "\n"


def render_finding(finding) -> str:
    # Messages include location for consumers that only display message fields.
    return f"[{finding.code}] {_clean_text(finding.message)}"


def render_text(analysis: Analysis, *, show_files: bool) -> str:
    s = summary(analysis)
    # Round KiB to tenths (ties to even) without converting an arbitrarily
    # large but valid integer estimate to a bounded float.
    tenths, remainder = divmod(analysis.total_bytes * 10, 1024)
    tenths += int(remainder > 512 or (remainder == 512 and tenths % 2 == 1))
    kib = f"{tenths // 10}.{tenths % 10}"
    lines = [f"ifsdoctor report for {_clean_text(analysis.parsed.source_name)}",
             f"processor: {_clean_text(analysis.processor or 'unknown')}   files: {s['files']}   est. image size: {analysis.total_bytes} bytes ({kib} KiB)",
             f"findings: {s['errors']} errors, {s['warnings']} warnings, {s['infos']} infos", ""]
    lines.extend(render_finding(f) for f in analysis.findings)
    if show_files:
        if lines[-1] != "":
            lines.append("")
        lines.append("target\tkind\tsize\test\thost")
        for r in analysis.flat:
            e = r.entry
            host = r.host_path or ("inline" if e.kind == "inline" else f"link -> {e.link_target}" if e.kind == "link" else "MISSING")
            lines.append(f"{_clean_text(e.target)}\t{e.kind}\t{r.size if r.size is not None else '-'}\t{r.est_size if r.est_size is not None else '-'}\t{_clean_text(host)}")
    return "\n".join(lines).rstrip() + "\n"


def render_json(analysis: Analysis) -> str:
    return _json_dumps({"tool": "ifsdoctor", "version": __version__, "buildfile": analysis.parsed.source_name,
                       "summary": summary(analysis), "findings": [asdict(f) for f in analysis.findings],
                       "files": [{"target": r.entry.target, "host": r.host_path, "kind": r.entry.kind,
                                  "size": r.size, "est_size": r.est_size, "line": r.entry.line} for r in analysis.flat]})


def render_sarif(analysis: Analysis) -> str:
    """Render a SARIF 2.1.0 log without changing the existing JSON report."""
    levels = {"error": "error", "warning": "warning", "info": "note"}
    rules = [{"id": code, "shortDescription": {"text": info["title"]},
              "fullDescription": {"text": info["rationale"]},
              "defaultConfiguration": {"level": levels[info["severity"]]}}
             for code, info in RULE_INFO.items()]
    source = Path(analysis.parsed.source_name).as_posix()
    try:
        source_bytes = os.fsencode(source)
    except UnicodeEncodeError:
        # API callers can supply isolated surrogates outside surrogateescape.
        source_bytes = source.encode("utf-8", errors="surrogatepass")
    uri = quote_from_bytes(source_bytes, safe="/")
    # Artifact names are filesystem paths, never URI schemes or authorities.
    # Keep the decoded path exact while preventing //host and scheme: names
    # from directing SARIF consumers to remote resources.
    if uri.startswith("//"):
        uri = "%2F" + uri[1:]
    results = []
    for finding in analysis.findings:
        location = {"artifactLocation": {"uri": uri}}
        if finding.line is not None:
            location["region"] = {"startLine": finding.line}
        results.append({"ruleId": finding.code, "level": levels[finding.severity],
                        "message": {"text": finding.message},
                        "locations": [{"physicalLocation": location}]})
    return _json_dumps({"version": "2.1.0",
                       "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                       "runs": [{"tool": {"driver": {"name": "ifsdoctor", "version": __version__,
                                                     "rules": rules}}, "results": results}]})
