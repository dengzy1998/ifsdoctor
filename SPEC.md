# ifsdoctor — Engineering Spec

Read BUILD-BRIEF.md first for context. This spec is normative: module names,
function signatures, rule codes, CLI behaviour, and JSON schema below are the
contract. The round 2 policies in §12 supersede older descriptions where stated. Where the spec says "documented simplification", implement exactly
that and note it in docs/RULES.md.

## 1. Product

`ifsdoctor` — a pre-flight analyzer for QNX 8.0 `mkifs` buildfiles (the input
language used to build QNX OS images / IFS boot images). Host tool: Linux
(also runs on macOS/Windows), Python ≥ 3.9, **zero runtime dependencies**
(stdlib only). It parses a buildfile, resolves host files the way mkifs does,
lints for structural/security/boot problems, estimates image size, and emits
text or JSON reports with CI-friendly exit codes.

## 2. Repository layout (project root = repo root)

```
pyproject.toml            # setuptools, src layout, console script, pytest config
LICENSE                   # MIT (write the standard MIT text, copyright "ifsdoctor contributors")
README.md
.gitignore                # __pycache__, .venv, dist, *.egg-info
src/ifsdoctor/__init__.py # __version__ = "0.1.0"
src/ifsdoctor/model.py
src/ifsdoctor/parser.py
src/ifsdoctor/rules.py
src/ifsdoctor/analyze.py
src/ifsdoctor/report.py
src/ifsdoctor/cli.py
tests/test_parser.py
tests/test_rules.py
tests/test_analyze.py
tests/test_cli.py
tests/test_examples.py
examples/minimal/         # minimal.build + README.md (clean: 0 findings)
examples/qemu-aarch64/    # qemu-aarch64.build + README.md (clean: 0 errors, 0 warnings)
examples/broken/          # broken.build + EXPECTED.md (seeds >= 6 distinct finding codes)
docs/RULES.md             # every rule: code, severity, rationale, QNX doc reference
docs/TUTORIAL.md          # codelab-style tutorial (see §9)
DEMO-SCRIPT.md            # <3-minute demo video script outline
ON-QNX-VERIFICATION.md    # checklist for the SDP/QEMU verification pass (see §10)
```

pyproject: name `ifsdoctor`, version 0.1.0, `requires-python = ">=3.9"`,
`[project.scripts] ifsdoctor = "ifsdoctor.cli:main"`,
`[tool.pytest.ini_options] pythonpath = ["src"]`, testpaths = ["tests"].
Tests run with the system python3 + pytest from the project root; no venv,
no pip install needed for tests (pythonpath handles imports). The CLI must
also work via `python3 -m ifsdoctor` — add `src/ifsdoctor/__main__.py`.

## 3. Data model (model.py)

Use dataclasses. No third-party types.

```python
@dataclass
class Attribute:
    name: str            # e.g. "uid", "script", "virtual"
    value: str | None    # None for boolean/flag attributes
    enabled: bool        # True for +name / bare name, False for -name
    conditional: bool    # True if prefixed with '?'
    line: int            # 1-based source line where this assignment appeared

@dataclass
class FileEntry:
    target: str                  # path in the image, e.g. "/proc/boot/procnto"
    host: str | None             # host path as written (post-expansion); None for inline & links
    kind: str                    # "file" | "inline" | "link" | "dir"
    inline_content: str | None   # for kind == "inline"
    link_target: str | None      # for kind == "link" (the host field holds the link dest)
    attrs: dict[str, Attribute]  # EFFECTIVE attributes for this entry (persistent state + line attrs)
    line: int                    # 1-based source line of the filespec
    children: list["FileEntry"]  # for kind == "dir": expanded entries (filled by analyze)

@dataclass
class ParsedBuildfile:
    entries: list[FileEntry]
    variables_used: list[tuple[str, int]]   # (name, line) for every $VAR expansion site
    source_name: str

@dataclass
class Finding:
    code: str        # e.g. "E001"
    severity: str    # "error" | "warning" | "info"
    line: int | None
    target: str | None
    message: str

@dataclass
class ResolvedFile:
    entry: FileEntry
    host_path: str | None   # absolute resolved host path, None if unresolved/inline/link
    size: int | None        # payload bytes (host file size or inline content bytes); None if unresolved
    est_size: int | None    # after compression estimate

@dataclass
class Analysis:
    parsed: ParsedBuildfile
    resolved: list[ResolvedFile]     # top-level entries, dirs expanded via entry.children + matching ResolvedFile list `flat`
    flat: list[ResolvedFile]         # every file incl. dir children, in buildfile order
    findings: list[Finding]
    total_bytes: int                 # sum of est_size over flat + per-file overhead (see §6)
    processor: str | None            # from virtual= attr cpu token if present
```

## 4. Parser (parser.py)

`parse_buildfile(text: str, source_name: str = "<string>", env: Mapping[str, str] | None = None) -> ParsedBuildfile`

Grammar (grounded in the official QNX 8.0 `mkifs` reference and the
"Buildfile syntax" doc; implement exactly this):

- Lines are processed in order. `#` starts a comment **only** when it is the
  first character of the line or is preceded by a space/tab, and never inside
  an inline file or inside double quotes.
- A line may begin with one attribute block `[...]`. Tokens inside are
  whitespace-separated; ALL attributes for a line live in ONE block
  (`[uid=0] [gid=0] file` is a syntax quirk: treat the second `[...]` as part
  of the filespec text — do not special-case it; it will simply parse as an
  odd filename, which is acceptable).
- Attribute token forms: `?` optional prefix (conditional); then `+name`
  (boolean on), `-name` (boolean off), `name=value` (value; value may be
  double-quoted and may contain commas/spaces when quoted), or bare `name`
  (flag, enabled=True, value=None). No spaces around `=`.
- Attribute state: an attribute-only line updates the **persistent state**
  (a dict name -> Attribute). A line with attributes AND a filespec applies
  the merged state (persistent + line attrs) to that entry only; persistent
  state is NOT mutated by such a line. A `?`-conditional attribute applies
  only if the name is not already set in the merged state.
- Filespec forms (after the optional attribute block):
  1. `path` — plain. host = path; target = prefix-join (see below).
  2. `target=host` — split on the first unquoted `=`. If the entry's
     effective `type` attribute equals `link`, kind = "link" and
     link_target = host (host field still stores it).
  3. `target={` — inline file: the rest of the line must be exactly `{`
     (after comment strip). Content lines follow verbatim (no comment or
     attribute processing; leading spaces preserved) until a line whose
     stripped content is exactly `}`. Inside content, `\}` and `\\` are
     escapes: when capturing content, unescape `\}` -> `}` and `\\` -> `\`
     (a line consisting of `\}` is content, not the terminator).
     Unterminated inline file at EOF -> raise `BuildfileSyntaxError`
     (define it in parser.py) with the opening line number.
  4. A host path that turns out to be a directory is NOT decided by the
     parser; parser emits kind="file" and analyze reclassifies to "dir"
     when the resolved host path is a directory.
- Filenames may be double-quoted (`"..."`) to contain spaces; unquote them.
- Escapes outside inline files: `\\` -> `\`, `\"` -> `"`, `\]` -> `]`
  (inside attribute blocks), `\$` -> literal `$` (no expansion),
  backslash-newline = line continuation (join before tokenizing).
- Variable expansion: in attribute values and filespec paths, expand
  `$NAME` and `${NAME}` from `env` (default: empty mapping — the CLI passes
  only QNX_TARGET/MKIFS_PATH/PROCESSOR plus explicit --define values). Record every expansion site in
  `variables_used`. Undefined variables expand to "" and are still recorded
  (rules.py turns them into findings). Expansion does NOT apply inside
  inline file contents (mkifs expands variables in script contents at
  runtime, not parse time — documented simplification: we do not expand
  inline contents at all).
- **prefix semantics:** the `prefix` value attribute (default `/proc/boot`)
  is part of persistent state. For plain filespecs (form 1), target =
  prefix.rstrip('/') + '/' + path.lstrip('/') when path is relative;
  if path is absolute (starts with '/'), target = path. For `target=host`
  forms, target is used verbatim. Document this in docs/RULES.md as a
  simplification (real mkifs prefix handling has more cases).
- Blank lines and comment-only lines are skipped. A line with neither
  attributes nor filespec is skipped.
- Malformed attribute block (unterminated `[`) -> BuildfileSyntaxError
  with line number.

## 5. Attribute table (rules.py or parser.py — put KNOWN_ATTRIBUTES in rules.py)

From the QNX 8.0 mkifs reference (authoritative list):

- Value attributes: `autoso, cd, chain, cksum, dperms, drop, filter, gid,
  image, keepsection, linker, module, mount, mtime, pagesizes, perms,
  phys_align, physical, prefix, ram, search, sha256, sha512, type, uid,
  virtual`
- Boolean attributes (+/-): `autolink, big_pages, bigendian, dupignore,
  followlink, include, keeplinked, optional, page_align, raw, script`
- Either form: `compress` (boolean in older QNX, value-accepting in 8.0 —
  accept both, never unknown)
- Flag attributes (bare): `ifs_csa`
- `code` and `data` (value, e.g. `data=copy`, `data=uip` — present in real
  buildfiles; accept as known value attributes)

Value validation (violations -> E010):
- `uid`/`gid`: decimal integer 0..65535, a non-empty identifier
  ([A-Za-z_][A-Za-z0-9_-]*), or `*` (id taken from the host file).
  Anything else is invalid.
- `perms`/`dperms`: the three mkifs forms — 3 or 4 octal digits (each 0-7),
  optionally with a leading `0` making 4-5 chars total (accept regex
  ^0?[0-7]{3,4}$); `*` (host file's permissions); or comma-separated
  symbolic clauses [ugoa]*[-=+][rwxsgt]+ such as `+x` or `u=rwx,go=rx`.
- `type`: one of {file, link, dir, fifo, sock, chr, blk}.
- `sha256`: exactly 64 hex chars; `sha512`: exactly 128 hex chars.
- `virtual`: free-form (do not validate beyond non-empty).

## 6. Analysis (analyze.py)

```python
def analyze(parsed: ParsedBuildfile, *, roots: Sequence[str] = (),
            processor: str | None = None, cwd: str | None = None,
            env: Mapping[str, str] | None = None,
            compress_ratio: float = 0.55) -> Analysis
```

Host resolution order for a host path P (mirrors mkifs; document it):
1. If P is absolute: itself.
2. If P contains '/': cwd/P, then each search root (below) with P appended.
3. Bare name: cwd/P, then search roots.
Search roots, in order: for each rootdir in `roots` (CLI `--root`,
repeatable) then `$QNX_TARGET` (if in env): the subpaths
`{root}/{PROC}/sbin`, `{root}/{PROC}/usr/sbin`, `{root}/{PROC}/boot/sys`,
`{root}/{PROC_BASE}/boot/sys`, `{root}/{PROC}/bin`, `{root}/{PROC}/usr/bin`,
`{root}/{PROC}/lib`, `{root}/{PROC}/lib/dll`, `{root}/{PROC}/usr/lib`,
where PROC = `processor` arg or env PROCESSOR or `"aarch64le"`, and
PROC_BASE = PROC with a trailing `le`/`be` stripped (e.g. aarch64le ->
aarch64; x86_64 stays x86_64). Then: paths from the effective `search=`
attribute at that entry (colon-separated), resolved relative to cwd;
then `$MKIFS_PATH` entries (colon-separated) if in env.
First existing path wins. A resolved directory reclassifies the entry to
kind="dir": walk it recursively (sorted order, follow no symlinks),
each contained file becomes a child FileEntry with target =
entry.target.rstrip('/') + '/' + relpath, inheriting the dir entry's
effective attrs; drop= patterns (comma- or |-separated globs in the
effective `drop` attribute) exclude matching basenames. Cap expansion at
10,000 files (raise no error; add info finding I017 if capped).

Sizes: file -> os.path.getsize; inline -> len(content.encode('utf-8'));
link -> 0; dir -> sum of children. Compression: if the entry's effective
attrs enable `compress` (+compress, bare compress, or compress=<anything>),
est_size = ceil(size * compress_ratio); else est_size = size.
`total_bytes` = sum(est_size over flat) + 128 * len(flat) (documented
per-file IFS overhead heuristic).

`analyze` also runs all rules (§7) and returns findings sorted by
(line is None, line, code).

## 7. Rules (rules.py)

`run_rules(analysis-ish inputs) -> list[Finding]` — design the exact
internal API yourself, but every rule below must exist with this code,
severity, and trigger. Messages must name the target/path and line where
applicable.

| Code | Sev | Trigger |
|------|-----|---------|
| W001 | warning | attribute name not in the known table (§5) |
| E001 | error | host file/dir unresolved AND effective +optional not set |
| I002 | info | host file unresolved but +optional set (mkifs skips it) |
| E003 | error | duplicate target path among flat entries, unless the later entry has +dupignore effective |
| E004 | error | no entry carries `virtual=` or `physical=` (no bootstrap defined) |
| E005 | error | bootstrap inline content (the entry with virtual=/physical=) contains no line whose first program token's basename starts with `procnto` |
| W006 | warning | bootstrap inline content's first non-empty, non-comment program line basename does not start with `startup` |
| W007 | warning | no entry has +script effective (no startup script in image) |
| E008 | error | a +script entry's inline content invokes a program (see below) not present among flat entry targets/basenames and not in BUILTINS |
| W009 | warning | $VAR used but not defined in env (one finding per distinct variable, first line) |
| E010 | error | attribute value fails §5 validation |
| W011 | warning | effective perms has setuid (0o4000) or setgid (0o2000) bit — message notes owner uid |
| W012 | warning | effective perms is world-writable (0o002) and entry is an executable file (perms & 0o111) or any file under /proc/boot |
| W013 | warning | type=link entry whose link_target is absolute and not among flat targets; or relative and (link dir + target) not among flat targets |
| W014 | warning | bootstrap entry payload (sum of its inline content bytes) — no: bootstrap host payload unknown; instead: any single flat file with est payload > 1 MiB and +raw effective (unstripped debug kept) -> warning naming file and size |
| W015 | warning | bootstrap entry does NOT enable compress while the bootstrap's own referenced payload is large — implement as: entry with virtual=/physical= whose inline content is >= 4 KiB and compress not enabled (proxy for an uncompressed boot block; document the proxy honestly in docs/RULES.md) |
| I016 | info | emitted once when analysis completes with a resolvable image: "estimated image size X bytes across N files" — put this in the report summary, NOT in findings. (Do not emit as a Finding.) |

Script program extraction (for E008): for each line of a +script inline
content: strip; skip empty and `#` comments; strip leading `[...]` modifier
blocks (possibly several); repeatedly strip leading `NAME=value` env
assignments; if the remaining line starts with a builtin or the first token
is empty, skip; the first token is the program; strip a trailing `&`.
Compare: if program contains '/', match against flat targets exactly OR
target endswith program when program starts with '/' (targets are absolute
in-image paths; compare normalized). If bare name, match against basenames
of flat targets. BUILTINS = {"reopen", "waitfor", "display_msg",
"procmgr_symlink", "on", "umask", "cd", "export", "echo", "set", "unset",
"exec"}.
Note: bootstrap (.boot) content lines invoke startup/procnto with env
assignments too — E008 applies ONLY to +script entries, not bootstrap.

For E005/W006: bootstrap program lines = inline content lines processed
with the same env-assignment stripping (no modifier blocks in .boot
content typically, but tolerate them).

## 8. Report + CLI (report.py, cli.py)

report.py:
- `render_text(analysis, *, show_files: bool) -> str` — sections:
  ```
  ifsdoctor report for <source>
  processor: <cpu|unknown>   files: N   est. image size: X bytes (Y KiB)
  findings: E errors, W warnings, I infos
  <blank>
  [E001] line 12 /proc/boot/foo: host file 'foo' not found (searched: ...)
  ...
  ```
  With show_files, append a table: target, kind, size, est, host (or
  "inline"/"link -> dest"/"MISSING").
- `render_json(analysis) -> str` — schema:
  ```json
  {"tool":"ifsdoctor","version":"0.1.0","buildfile":"...",
   "summary":{"files":0,"errors":0,"warnings":0,"infos":0,"image_bytes_est":0,"processor":null},
   "findings":[{"code":"E001","severity":"error","line":12,"target":"/proc/boot/foo","message":"..."}],
   "files":[{"target":"...","host":"...|null","kind":"file","size":0,"est_size":0,"line":3}]}
  ```
  JSON must be deterministic (sorted keys not required; stable order =
  buildfile order for files, sorted findings as in Analysis).

cli.py: argparse with subcommands `check` and `report`; shared options:
positional `buildfile`; `--root DIR` (repeatable); `--processor CPU`;
`--define NAME=VALUE` (repeatable, overrides env); `--format text|json|sarif`
(default text); `--fail-on error|warning|info|never` (default error);
`--compress-ratio FLOAT` (default 0.55); `--cwd DIR` (default: process
cwd). `check` prints findings + one summary line (text) or the JSON doc;
`report` prints the full report (text incl. file table, or JSON).
Exit codes: 2 on usage error / unreadable buildfile / BuildfileSyntaxError
(message to stderr); else 1 if any finding severity >= --fail-on threshold
(order: error > warning > info), else 0. `--version` prints version.
Reading the buildfile: UTF-8, errors="strict"; UnicodeDecodeError -> exit 2
with a clear message.

## 9. Examples + tutorial + demo script

- examples/minimal/minimal.build: smallest bootable image: `[search=files]`
  line, a `[virtual=x86_64,bios] .boot = { ... }` inline block whose content
  runs a startup line then `PATH=/proc/boot procnto`, a `[+script] .script`
  inline that runs `reopen`, then `[+session] PATH=:/proc/boot esh` — wait:
  modifiers like [+session] appear INSIDE script content lines; the .script
  content must only invoke programs present in the image (esh, plus files
  listed: procnto is in .boot content, not an entry — E008 matches against
  flat entry targets/basenames only, so .script may invoke: esh (entry),
  devc-ser8250 (entry) etc. Keep .script to: `devc-ser8250 ... &`,
  `reopen`, `[+session] PATH=:/proc/boot esh`. Files listed as entries:
  `libc.so`, `devc-ser8250`, `esh` — resolved via search=files to dummy
  files you create under examples/minimal/files/ (small text files are
  fine; contents irrelevant). One `[type=link] /dev/console=/dev/ser1`
  link — /dev/ser1 is NOT an entry -> W013! Avoid: link to a target that
  exists, e.g. `[type=link] /proc/boot/libc.so.1=/proc/boot/libc.so`.
  Expected: **zero findings**.
- examples/qemu-aarch64/qemu-aarch64.build: realistic QEMU aarch64 image:
  `[virtual=aarch64le,raw] .boot` with `startup-qemu-aarch64` style first
  line (basename starts with "startup" -> no W006) then procnto-smp line;
  .script starting devc-ser8250, an slogger2-style line? Only invoke
  programs that are entries. Entries: procnto is inside .boot content
  (not an entry) — fine. Add entries: devc-ser8250, esh, ksh (link to esh?
  use `[type=link] /proc/boot/ksh=/proc/boot/esh`), libc.so, libgcc_s.so.1,
  a config inline file `[data=copy]`? data= is an attr line: use
  `[uid=0 gid=0 perms=0644] /etc/system/config.txt={...}` inline small.
  Add one +compress'd data file to exercise size estimation. Dummy host
  files under files/ via [search=files]. Expected: **zero errors, zero
  warnings**.
- examples/broken/broken.build + EXPECTED.md: seed at least these codes:
  E001 (missing host file), E003 (duplicate target), E008 (script invokes
  `devb-eide` which is not an entry), W001 (unknown attribute, e.g.
  `[frobnicate=3]`), E010 (bad perms `[perms=0999]`), W011 (setuid perms
  04755 on a file), W009 (undefined $QNX_STAGE variable in a path).
  EXPECTED.md lists the expected codes. Tests assert set equality of
  codes (not messages).
- docs/TUTORIAL.md: codelab format with numbered steps and exact commands:
  "Pre-flight your QNX 8.0 boot image with ifsdoctor" — install from
  source, run on broken example, read each finding, fix the buildfile
  step by step, re-run clean, add to CI (exit-code contract), finish with
  the on-QNX confirmation step pointing at ON-QNX-VERIFICATION.md.
- DEMO-SCRIPT.md: timed outline (<3 min): problem (mkifs fails late),
  run on broken.build, fix one finding live, clean run on qemu-aarch64,
  JSON in CI, closing line. Terminal commands only (host demo).
- ON-QNX-VERIFICATION.md: exact remaining steps once the SDP is available:
  install SDP 8.0 via QNX Everywhere, source qnxsdp-env, run the real
  `mkifs` on examples/qemu-aarch64 (adapted search paths to $QNX_TARGET),
  boot the image in QEMU (qemu-system-aarch64 with the QNX qemu BSP
  image), capture console log showing .script execution. Mark clearly:
  NOT YET RUN — requires the entrant's QNX Everywhere account.

## 10. README.md

Sections: what it is (2-3 sentences), why (mkifs fails late; boot images
are safety-relevant), install (`pip install .` or run from source with
PYTHONPATH=src), quickstart on the examples, command reference, rules
summary table (code + one-liner each), "QNX connection" section (the
buildfile grammar/attribute set/search model are QNX 8.0 mkifs-specific;
link the official QNX 8.0 mkifs doc URL
https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html),
"Build and run instructions (hackathon)" section stating: QNX version
8.0; target platform for the tool = Linux host (the tool analyzes images
FOR QNX 8.0 targets incl. QEMU aarch64/x86_64); toolchain = Python 3.9+,
no QNX SDP required to run the tool; SDP required only for the optional
ON-QNX-VERIFICATION pass. Development: `python3 -m pytest`. License: MIT.

## 11. Tests

pytest, stdlib only. Cover at minimum:
- parser: comment rules (# glued to token is not a comment), attribute
  persistence vs same-line non-persistence, conditional `?` attributes,
  boolean/value/flag forms, quoted filenames, inline file capture with
  escapes and unterminated error, variable expansion + recording,
  target=host split, type=link kind, prefix join for plain paths,
  backslash-newline continuation.
- rules: one focused test per rule code in §7 (positive + at least the
  E-codes' negative cases), incl. dupignore suppressing E003, +optional
  downgrading E001->I002, E008 env-assignment and modifier stripping,
  builtin exemption.
- analyze: resolution order (cwd beats roots; root subpath layout found;
  search= attribute), dir expansion + drop= patterns, size estimation
  with and without compress, total overhead math.
- cli: exit codes (0 clean, 1 on error findings, 1 on warning with
  --fail-on warning, 2 on missing file, 2 on syntax error), JSON output
  parses and matches schema keys, --define satisfies W009.
- examples: minimal + qemu-aarch64 produce zero findings (run with
  cwd=example dir); broken produces exactly the EXPECTED.md code set.

Target: a substantial suite (60+ tests). All tests must pass with
`python3 -m pytest` from the project root. Record the final count in
your summary.

## 12. Round 2 resource and input policies (2026-11-27)

The CLI also provides `explain CODE`, `diff OLD NEW --format text|json`, and
SARIF 2.1.0 for check/report, as documented in README.md. Completed diffs exit
0 regardless of findings; input/usage failures exit 2. JSON schema remains
unchanged. All three analysis commands share these input policies:

- Regular files only, bounded read of at most 4,194,304 bytes plus one byte
  to detect overflow; strict UTF-8. NUL-containing binary/IFS inputs are rejected.
  Compiled IFS image parsing is outside this product's scope.
- The parser API accepts at most 4,194,304 source characters and 200,000
  physical lines. Expansion is bounded before joins: 8,388,608 output
  characters across targets, hosts and attributes; 200,000 variable reference
  records. There are at most 10,000
  entries, 10,000 explicit attribute assignments and 100,000 effective
  attribute slots copied across logical lines. Limits raise BuildfileSyntaxError.
  Directory expansion also limits the total effective attribute slots in parsed
  entries plus retained directory children to 100,000; it charges each child
  before allocating its attribute dictionary. Overflow raises ValueError.
- Continuation joining collects fragments and source-line maps once; script
  modifier scanning advances indices without repeated suffix copies or removal
  from the head of a list. Script command scanning validates each line while
  retaining only the first executable token; malformed-line fallback also
  streams tokens instead of materializing a list proportional to token count.
- CPU configuration (`--processor` or PROCESSOR) must match
  `[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}`, excluding `.` and `..`.
  `virtual=` remains descriptive buildfile metadata and does not choose host
  search paths in this implementation.
- Directory traversal visits at most 20,000 children across an analysis,
  including directories, skipped symlinks and dropped files. Overflow raises
  ValueError (CLI exit 2). Scans collect at most that budget before sorting,
  use an explicit stack, skip nested symlinks, and propagate I/O errors.
  A `drop=` attribute may contain at most 256 comma- or pipe-separated glob
  patterns, each no longer than 256 characters. Larger values fail before
  directory traversal begins.
  The existing 10,000-files-per-directory I017 cap remains in effect.
- Host lookup accepts at most 256 configured roots/search components, each
  at most 4,096 characters; an expanded host candidate may be up to the
  parser's 4 MiB source bound. A single analysis may construct at most 20,000
  candidate paths and 8 MiB of candidate-path text. These bounds cover
  `search=`, `MKIFS_PATH`, root lists, cwd, and host candidates; overages fail
  with ValueError before the next filesystem lookup. Continued-line source
  map slices share their compact index instead of copying it.
- Retained diagnostics share a budget of 8,388,608 message characters and
  20,000 findings per analysis, including I017 directory-cap notices. Source
  location prefixes are charged before construction so repeated long target
  labels cannot multiply otherwise bounded input into unbounded retained text.
  Overflow raises ValueError (CLI exit 2, without partial output).
- Roots remain search candidates, not a sandbox; absolute/parent host paths
  and explicitly selected source symlinks are supported. No extraction,
  buildfile command execution or writes to resolved payloads occur.

Limit errors do not yield partial CLI output. Diagnostic stderr and terminal
reports replace Unicode control/format characters and line/paragraph separators
(categories Cc, Cf, Zl and Zp) with `?`; isolated surrogate characters
(category Cs), including undecodable filesystem bytes, are also replaced.
JSON, diff JSON and SARIF escape isolated surrogates so output remains UTF-8;
JSON string values round-trip without losing filesystem escape characters.
SARIF artifact URIs percent-encode original filesystem bytes where representable
by the host filesystem codec. For API-only unencodable surrogate strings, the
URI uses UTF-8 surrogatepass bytes. Actual runtime
validation covers Linux/Python 3.12; macOS/Windows and QNX runtime compatibility
remain unverified. Limits do not turn local filesystem analysis into an isolation
boundary against concurrent filesystem changes.

Phase-2 privacy: E010 omits invalid attribute values; W011 omits invalid owner
uids. These controls are not general redaction of deliberately supplied path or
payload variables. API callers must use a minimal explicit environment.
