"""Public data objects shared by parsing, analysis, and reporting."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Attribute:
    name: str
    value: str | None
    enabled: bool
    conditional: bool
    line: int


@dataclass
class FileEntry:
    target: str
    host: str | None
    kind: str
    inline_content: str | None
    link_target: str | None
    attrs: dict[str, Attribute]
    line: int
    children: list[FileEntry]


@dataclass
class ParsedBuildfile:
    entries: list[FileEntry]
    variables_used: list[tuple[str, int]]
    source_name: str


@dataclass
class Finding:
    code: str
    severity: str
    line: int | None
    target: str | None
    message: str


@dataclass
class ResolvedFile:
    entry: FileEntry
    host_path: str | None
    size: int | None
    est_size: int | None


@dataclass
class Analysis:
    parsed: ParsedBuildfile
    resolved: list[ResolvedFile]
    flat: list[ResolvedFile]
    findings: list[Finding]
    total_bytes: int
    processor: str | None
