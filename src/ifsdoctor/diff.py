"""Compare analyses by image target and diagnostic identity."""
from __future__ import annotations

from .model import Analysis
from .report import _clean_text, _json_dumps


def _target_sizes(analysis: Analysis) -> dict:
    # Invalid duplicate targets still contribute payload to the size estimate.
    # Aggregate them rather than silently losing all but the last entry.
    sizes = {}
    for resolved in analysis.flat:
        target, size = resolved.entry.target, resolved.est_size
        previous = sizes.get(target, 0)
        sizes[target] = None if previous is None or size is None else previous + size
    return sizes


def compare_analyses(old: Analysis, new: Analysis) -> dict:
    """Return the diff JSON schema; targets are sorted for stable output.

    Findings match only on (code, target), ignoring source line and message.
    Repeated findings with that identity are reported once, in analysis order.
    Unknown payload sizes stay None rather than being mistaken for zero.
    """
    old_sizes, new_sizes = _target_sizes(old), _target_sizes(new)
    def index_findings(analysis):
        findings = {}
        for finding in analysis.findings:
            findings.setdefault((finding.code, finding.target), finding)
        return findings

    old_findings, new_findings = index_findings(old), index_findings(new)

    def finding_delta(source, other):
        return [{"code": f.code, "severity": f.severity, "target": f.target,
                 "message": f.message}
                for key, f in source.items() if key not in other]

    return {
        "added": sorted(new_sizes.keys() - old_sizes.keys()),
        "removed": sorted(old_sizes.keys() - new_sizes.keys()),
        "size_changed": [{"target": target, "old": old_sizes[target], "new": new_sizes[target]}
                         for target in sorted(old_sizes.keys() & new_sizes.keys())
                         if old_sizes[target] != new_sizes[target]],
        "total_old": old.total_bytes,
        "total_new": new.total_bytes,
        "findings_added": finding_delta(new_findings, old_findings),
        "findings_resolved": finding_delta(old_findings, new_findings),
    }


def render_diff_json(comparison: dict) -> str:
    return _json_dumps(comparison)


def render_diff_text(comparison: dict) -> str:
    lines = ["ifsdoctor diff"]

    def section(title, items):
        lines.extend(["", title + ":"])
        lines.extend("  " + item for item in items)
        if not items:
            lines.append("  (none)")

    def size(value):
        return "unknown" if value is None else f"{value} bytes"

    section("Targets added", [_clean_text(t) for t in comparison["added"]])
    section("Targets removed", [_clean_text(t) for t in comparison["removed"]])
    section("Target sizes changed", [f"{_clean_text(c['target'])}: {size(c['old'])} -> {size(c['new'])}"
                                     for c in comparison["size_changed"]])
    old, new = comparison["total_old"], comparison["total_new"]
    lines.extend(["", f"Total estimated size: {old} -> {new} bytes",
                  f"Total size delta: {new - old:+d} bytes"])
    for key, title in (("findings_added", "Findings added"), ("findings_resolved", "Findings resolved")):
        section(title, [f"[{f['code']}] {f['severity']}: {_clean_text(f['message'])}" for f in comparison[key]])
    return "\n".join(lines) + "\n"
