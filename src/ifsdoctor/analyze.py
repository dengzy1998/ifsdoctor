"""Host-file resolution, bounded directory expansion and payload estimation."""
from __future__ import annotations

import fnmatch
from itertools import chain
import math
import os
import re
from pathlib import Path
from typing import Mapping, Sequence

from .model import Analysis, FileEntry, Finding, ParsedBuildfile, ResolvedFile
from .rules import RULE_INFO, enabled, run_rules
from .parser import MAX_EFFECTIVE_ATTRIBUTES

MAX_DIRECTORY_FILES = 10_000
MAX_DIRECTORY_NODES = 20_000
MAX_DIRECTORY_PATH_CHARS = 8 * 1024 * 1024
MAX_SEARCH_PATHS = 256
MAX_SEARCH_PATH_LENGTH = 4096
MAX_SEARCH_CANDIDATES = 20000
MAX_SEARCH_CHARS = 8 * 1024 * 1024
MAX_DROP_PATTERNS = 256
MAX_DROP_PATTERN_LENGTH = 256


def _drop_patterns(value: str) -> list[str]:
    # One overflow element is enough to reject; never materialize every
    # attacker-controlled separator before checking the count.
    patterns = re.split(r'[,|]', value, maxsplit=MAX_DROP_PATTERNS)
    if len(patterns) > MAX_DROP_PATTERNS:
        raise ValueError("drop pattern count limit exceeded")
    if any(len(pattern) > MAX_DROP_PATTERN_LENGTH for pattern in patterns):
        raise ValueError("drop pattern length limit exceeded")
    return patterns


def _search_paths(value: str) -> list[str]:
    paths = value.split(":", MAX_SEARCH_PATHS)
    if len(paths) > MAX_SEARCH_PATHS:
        raise ValueError("search path count limit exceeded")
    if any(len(path) > MAX_SEARCH_PATH_LENGTH for path in paths):
        raise ValueError("search path length limit exceeded")
    return paths


def analyze(parsed: ParsedBuildfile, *, roots: Sequence[str] = (),
            processor: str | None = None, cwd: str | None = None,
            env: Mapping[str, str] | None = None,
            compress_ratio: float = 0.55) -> Analysis:
    if not math.isfinite(compress_ratio) or compress_ratio < 0:
        raise ValueError("compress_ratio must be finite and non-negative")
    env = {} if env is None else env
    cwd = os.path.abspath(cwd or os.getcwd())
    if len(cwd) > MAX_SEARCH_PATH_LENGTH:
        raise ValueError("search cwd length limit exceeded")
    cpu = processor or env.get("PROCESSOR") or "aarch64le"
    if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}', cpu) or cpu in {".", ".."}:
        raise ValueError("invalid processor: expected a CPU identifier without path separators")
    base = re.sub(r'(le|be)$', '', cpu)
    if len(roots) + bool(env.get("QNX_TARGET")) > MAX_SEARCH_PATHS:
        raise ValueError("search root count limit exceeded")
    env_paths = _search_paths(env["MKIFS_PATH"]) if env.get("MKIFS_PATH") else []
    root_paths = []
    for root in list(roots) + ([env["QNX_TARGET"]] if env.get("QNX_TARGET") else []):
        if len(root) > MAX_SEARCH_PATH_LENGTH:
            raise ValueError("search root length limit exceeded")
        root = os.path.abspath(os.path.join(cwd, root))
        for sub in (f"{cpu}/sbin", f"{cpu}/usr/sbin", f"{cpu}/boot/sys", f"{base}/boot/sys",
                    f"{cpu}/bin", f"{cpu}/usr/bin", f"{cpu}/lib", f"{cpu}/lib/dll", f"{cpu}/usr/lib"):
            root_paths.append(os.path.join(root, sub))
    resolved, flat, extra = [], [], []
    searched = {}
    effective_attributes = sum(len(entry.attrs) for entry in parsed.entries)
    visited_nodes = 0
    directory_path_chars = 0
    search_candidates = 0
    search_chars = 0

    def bounded_walk(path):
        nonlocal visited_nodes
        pending = [path]
        while pending:
            parent = pending.pop()
            children = []
            with os.scandir(parent) as scan:
                for child in scan:
                    visited_nodes += 1
                    if visited_nodes > MAX_DIRECTORY_NODES:
                        raise ValueError("directory traversal limit exceeded")
                    children.append(child)
            children.sort(key=lambda child: child.name)
            dirs, files = [], []
            for child in children:
                if child.is_symlink():
                    continue
                if child.is_dir(follow_symlinks=False):
                    dirs.append(child.path)
                elif child.is_file(follow_symlinks=False):
                    files.append(child.name)
            yield parent, files
            pending.extend(reversed(dirs))

    def estimate(size, attrs):
        if not enabled(attrs, "compress"):
            return size
        product = size * compress_ratio
        if math.isfinite(product):
            return math.ceil(product)
        # Finite accepted ratios can overflow float multiplication. Retain
        # normal float rounding above and use integer arithmetic only here.
        numerator, denominator = compress_ratio.as_integer_ratio()
        return (size * numerator + denominator - 1) // denominator

    def resolve(entry):
        nonlocal search_candidates, search_chars
        host = entry.host or ""
        if len(host) > 4 * 1024 * 1024:
            raise ValueError("search candidate length limit exceeded")
        if os.path.isabs(host):
            candidate_paths = iter((host,))
        else:
            search = entry.attrs.get("search")
            paths = _search_paths(search.value) if search and search.value is not None else []
            paths += env_paths
            candidate_paths = chain(
                (os.path.join(cwd, host),),
                (os.path.join(p, host) for p in root_paths),
                (os.path.join(cwd, p, host) for p in paths),
            )
        candidates = []
        # Charge each candidate before retaining it. Eager construction would
        # multiply a large expanded host by every root before checking limits.
        for candidate in candidate_paths:
            candidate = os.path.abspath(candidate)
            search_candidates += 1
            search_chars += len(candidate)
            if len(candidate) > 4 * 1024 * 1024:
                raise ValueError("search candidate length limit exceeded")
            if search_candidates > MAX_SEARCH_CANDIDATES or search_chars > MAX_SEARCH_CHARS:
                raise ValueError("aggregate search budget exceeded")
            candidates.append(candidate)
        searched[id(entry)] = candidates
        return next((p for p in candidates if os.path.exists(p)), None)

    for entry in parsed.entries:
        # Re-analysis refreshes derived directory children instead of accumulating them.
        entry.children = []
        if entry.kind == "inline":
            size = len((entry.inline_content or "").encode("utf-8"))
            item = ResolvedFile(entry, None, size, estimate(size, entry.attrs))
        elif entry.kind == "link":
            item = ResolvedFile(entry, None, 0, 0)
        else:
            entry.kind = "file"
            path = resolve(entry)
            if path is not None and os.path.isdir(path):
                entry.kind = "dir"
                children = []
                drop = entry.attrs.get("drop")
                patterns = _drop_patterns(drop.value) if drop and drop.value else []
                capped = False
                for parent, files in bounded_walk(path):
                    for name in sorted(files):
                        childpath = os.path.join(parent, name)
                        if os.path.islink(childpath) or any(fnmatch.fnmatchcase(name, p) for p in patterns):
                            continue
                        if len(children) >= MAX_DIRECTORY_FILES:
                            capped = True
                            break
                        # Directory children copy effective attributes too. Charge
                        # before allocating the dictionary, across all entries.
                        effective_attributes += len(entry.attrs)
                        if effective_attributes > MAX_EFFECTIVE_ATTRIBUTES:
                            raise ValueError("effective attribute limit exceeded during directory expansion")
                        rel = Path(os.path.relpath(childpath, path)).as_posix()
                        # Target prefixes can be much larger than native paths.
                        # Bound all retained child path text across directories,
                        # before allocating another potentially large target.
                        target_prefix = entry.target.rstrip("/")
                        directory_path_chars += len(target_prefix) + 1 + len(rel) + len(childpath)
                        if directory_path_chars > MAX_DIRECTORY_PATH_CHARS:
                            raise ValueError("directory path text limit exceeded")
                        child = FileEntry(target_prefix + "/" + rel, childpath, "file", None, None,
                                          dict(entry.attrs), entry.line, [])
                        entry.children.append(child)
                        size = os.path.getsize(childpath)
                        children.append(ResolvedFile(child, childpath, size, estimate(size, child.attrs)))
                    if capped:
                        break
                if capped:
                    extra.append(Finding("I017", RULE_INFO["I017"]["severity"], entry.line, entry.target,
                                         f"line {entry.line} {entry.target}: directory expansion capped at {MAX_DIRECTORY_FILES} files"))
                item = ResolvedFile(entry, path, sum(c.size for c in children), sum(c.est_size for c in children))
                resolved.append(item)
                flat.extend(children)
                continue
            size = os.path.getsize(path) if path is not None else None
            item = ResolvedFile(entry, path, size, estimate(size, entry.attrs) if size is not None else None)
        resolved.append(item)
        flat.append(item)
    virtual = next((e.attrs["virtual"].value for e in parsed.entries if "virtual" in e.attrs), None)
    image_cpu = virtual.split(",", 1)[0] if virtual else processor or env.get("PROCESSOR")
    result = Analysis(parsed, resolved, flat, [], sum(r.est_size or 0 for r in flat) + 128 * len(flat), image_cpu)
    result.findings = sorted(run_rules(result, env=env, searched=searched, extra=extra),
                             key=lambda f: (f.line is None, f.line if f.line is not None else 0, f.code))
    return result
