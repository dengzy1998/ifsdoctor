# Rules, semantics and limits

SPEC.md is the v0.1.0 implementation contract. The references below give the
QNX background; the diagnostics are ifsdoctor policy, not official mkifs
diagnostic numbers. No SDK build or QEMU boot has yet been verified.

`src/ifsdoctor/rules.py:RULE_INFO` is the single source of truth for finding
codes, severities, titles and rationales. Rule emission, `ifsdoctor explain`
and SARIF rule descriptors use it directly. This document is maintained by
hand: when adding or removing a rule, update the table below in the same
change. `tests/test_docs.py` checks that the codes mentioned here match the
registry exactly; there is no separate documentation generator.

## Reference key

- **M:** [QNX SDP 8.0 mkifs utility reference](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html),
  especially attributes, host search paths, environment variables and scripts.
- **B:** [QNX 8.0 Buildfile syntax](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles/buildfile_syntax.html).
- **S:** [QNX 8.0 The script file](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles/nto_script.html).
- **P:** [QNX 8.0 The bootstrap file](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles/nto_bootstrap.html).

## Every diagnostic

| Code | Severity | Trigger and rationale | QNX reference |
| --- | --- | --- | --- |
| W001 | warning | Unknown attribute name; catches spelling errors. Known names are in `rules.KNOWN_ATTRIBUTES`. | M attributes; B |
| E001 | error | Host file/directory cannot be resolved and effective `+optional` is absent; missing required payload blocks a build. | M host paths, optional |
| I002 | info | Same missing payload with effective `+optional`; records an intentional skip. | M optional |
| E003 | error | Repeated flattened image target, unless the later entry has effective `+dupignore`; prevents ambiguous image contents. | M dupignore; B filespecs |
| E004 | error | No entry carries `virtual=` or `physical=`; checks for a defined bootstrap. | M virtual/physical; P |
| E005 | error | Inline bootstrap has no first program token whose basename starts with `procnto`; process manager is missing. | P; M bootstrap |
| W006 | warning | First nonempty, noncomment bootstrap program basename does not start with `startup`; unusual boot ordering. | P |
| W007 | warning | No entry has effective `+script`; startup actions may be missing. | M script; S |
| E008 | error | An inline `+script` invokes a program absent from flattened targets/basenames and not a builtin; likely runtime startup failure. | M scripts; S modifiers |
| W009 | warning | A parse-time variable is not defined in the supplied environment; one finding per distinct name at its first use. | M environment variables; B |
| E010 | error | An attribute fails the value validation below; catches malformed configuration. | M attribute descriptions |
| W011 | warning | Effective `perms` contains setuid (04000) or setgid (02000); privileged payload merits review. Message identifies owner uid (default 0). | M perms/uid/gid |
| W012 | warning | Effective `perms` is world-writable and the entry is executable, or is any file under `/proc/boot`; writable boot payload merits review. | M perms/prefix |
| W013 | warning | Image link destination is absent from flattened targets after resolving relative links against the link's image directory. | M type=link; B |
| W014 | warning | Any flattened payload has estimated size **greater than** 1 MiB and effective `+raw`; unstripped payload can dominate an image. | M raw |
| W015 | warning | Inline bootstrap content is **at least** 4096 UTF-8 bytes and compress is not enabled; review possible boot block growth. **Proxy only**, not a measurement of referenced bootstrap binaries. | M compress/virtual; P |
| I017 | info | A resolved directory has more than 10,000 retained files; expansion stops at 10,000 to bound analysis. The estimate is then partial. | B directory filespecs; local resource bound |

## Attributes and value validation

Value attributes: `autoso cd chain cksum dperms drop filter gid image
keepsection linker module mount mtime pagesizes perms phys_align physical
prefix ram search sha256 sha512 type uid virtual code data`.

Boolean attributes: `autolink big_pages bigendian dupignore followlink include
keeplinked optional page_align raw script`. `compress` accepts boolean, bare
and value forms. `ifs_csa` is a bare flag. `data=copy` and `data=uip` are
accepted. Known attributes without a specified validator are accepted without
attempting to emulate their runtime effect.

- `uid`/`gid`: decimal 0–65535, identifier `[A-Za-z_][A-Za-z0-9_-]*`, or `*` (id taken from the host file).
- `perms`/`dperms`: the three mkifs forms — octal `^0?[0-7]{3,4}$` (including `755`, `0755`, `04755`), `*` (host file's permissions), or comma-separated symbolic clauses `[ugoa]*[-=+][rwxsgt]+` (e.g. `+x`, `u=rwx,go=rx`). W011/W012 inspect only the octal form.
- `type`: `file`, `link`, `dir`, `fifo`, `sock`, `chr`, `blk`.
- `sha256`/`sha512`: exactly 64/128 hexadecimal characters. Hash contents
  are not verified against payloads.
- `virtual`: any nonempty value. CPU displayed in the report is its token
  before the first comma when available.

## Parser behavior

An attribute-only line updates persistent state. A filespec line overlays
its own attributes for that entry only. `?name` applies only when that name
is not already in the merged state, including earlier attributes in the
same block. Attribute objects retain assignment line numbers. Unknown and
invalid assignments are checked even if no later entry uses them.

Only one leading attribute block is recognized. A second block is ordinary
filespec text. `#` begins a comment only at line start or after space/tab,
outside double quotes and inline content. `name#suffix` is a filename.
Filenames and values can be double-quoted. Backslash continuations are
joined before tokenizing; entries retain the opening physical line while
attribute assignments and variable expansion sites retain their own physical
source lines.

Outside inline files, `\\`, `\"`, `\$`, and (in attributes) `\]` are decoded.
`$NAME` and `${NAME}` expand from the provided environment (parser default:
empty). Escaped dollars are literal. Undefined names expand to empty strings
and remain recorded for W009. Values inserted by expansion are not expanded
again. No host shell is ever run.

Input CRLF and CR line endings are normalized to LF, including inline content;
one initial UTF-8 BOM is removed. Inline content otherwise preserves whitespace.
A line whose stripped text is `}` closes the inline file; a `\}` line is content.
Inside content only `\}` → `}` and `\\` → `\` are decoded. **Documented
simplification:** inline variables are not expanded at all, either as host
variables or runtime script variables.

**Documented prefix simplification:** for a plain relative `path`, the image
target is `prefix.rstrip('/') + '/' + path.lstrip('/')`, default prefix
`/proc/boot`. Plain absolute paths remain absolute. For `target=host`, the
target is used verbatim. Real mkifs prefix behavior has additional cases.

## Resolution precedence

The exact v0.1.0 model is:

1. Absolute host path: try itself only.
2. Any relative host path (bare or containing `/`): try `cwd/path` first.
3. For each `--root` in order, then `QNX_TARGET` if provided, try the
   following subpaths with the host path appended:

   ```text
   PROC/sbin
   PROC/usr/sbin
   PROC/boot/sys
   PROC_BASE/boot/sys
   PROC/bin
   PROC/usr/bin
   PROC/lib
   PROC/lib/dll
   PROC/usr/lib
   ```

4. Effective `search=` colon-separated paths, relative to cwd.
5. `MKIFS_PATH` colon-separated paths, relative to cwd.

First existing path wins. `PROC` is the explicit processor argument, else
environment `PROCESSOR`, else `aarch64le`. `PROC_BASE` removes a trailing
`le` or `be` only (`x86_64` stays unchanged). `virtual=` supplies report
metadata, not the resolution CPU; pass `--processor` when needed.
The CLI inherits only `QNX_TARGET`, `MKIFS_PATH` and `PROCESSOR`, plus explicit
`--define` values; the Python APIs default to an empty environment. E010 omits
invalid attribute values, and W011 omits an invalid owner uid. `--cwd` never changes where the CLI reads the
buildfile argument.

**Documented search simplification:** these roots reproduce the requested
SDP layout but the precedence is the SPEC.md contract, not every mkifs
search mode. Notably, real mkifs also describes MKIFS_PATH-before-default
behavior; ifsdoctor intentionally puts it last. Consult M for actual SDK
behavior and confirm with `mkifs -v` before deployment.

A directory is recognized only after host resolution. It expands in sorted
`os.walk` order (files in each directory, then sorted subdirectories), without
following directory or file symlinks. Child targets append the relative
path to the image directory; attrs are inherited. `drop=` excludes matching
basenames using comma- or `|`-separated globs. Directory containers appear in
`Analysis.resolved`, with their children in `entry.children`; `Analysis.flat`
and report/JSON file lists contain the children instead of the container.
Each directory is capped at 10,000 retained files. Empty directories have
zero payload and contribute no flattened file overhead.

An explicitly named host symlink is resolved using normal filesystem
existence/type checks, so it can resolve to a file or the root of a directory
expansion. The symlink exclusion above applies to children encountered during
that expansion.

## Program extraction and limits

E008 applies only to inline entries with effective `+script`. Lines strip
leading bracket modifier blocks, then repeated `NAME=value` assignments;
the first remaining token is the program, with a trailing `&` removed.
Empty/comment lines and these builtins are exempt: `reopen waitfor
display_msg procmgr_symlink on umask cd export echo set unset exec`. Commands wrapped by a builtin are not
recursively inspected (including `on` and `exec`).

Bare programs match image target basenames. Programs containing `/` match
normalized targets exactly; an absolute program also matches a target
ending in that normalized program path, per SPEC.md. Presence is checked
against all flattened entries, including unresolved or optional entries;
E001/I002 separately report missing host content. No shell flow, dynamic
loader dependencies, shared-library ELF analysis or hardware driver probing
is performed. Bootstrap extraction uses the same modifier and assignment
stripping, but E005/W006 only inspect tokens, not referenced host payloads.

## Size estimates and security scope

File payloads use host byte size, inline payloads use UTF-8 byte length,
links use zero. Enabled `compress` (bare, `+compress` or `compress=anything`)
uses `ceil(payload_bytes * compress_ratio)` per file. `-compress` disables
it. Directory totals sum their already-estimated children. Unknown sizes
remain `None`/JSON `null` and contribute zero payload to a partial estimate.

**Documented heuristic:** image estimate = flattened payload estimates +
128 bytes × flattened entry count. This does not model real IFS alignment,
headers, ELF stripping, linker behavior or actual compression. W014 uses
estimated payload; W015 uses inline content length as an honest proxy and
cannot measure startup/procnto binaries embedded by mkifs. Estimated image
bytes and file count are summary data, never findings or severity counts,
even if other errors make the estimate partial.

Security checks use declared effective octal `perms`, not host mode bits or
effective security policy. They flag review candidates without assessing
exploitability. Bootstrap and script checks do not establish bootability.

## Round 2 input/traversal bounds

Resource and input failures return CLI exit 2 rather than a diagnostic code.
A 20,000-child traversal budget includes directories, symlinks and excluded files
and is separate from I017's 10,000-file expansion cap. Directory read errors
propagate as input errors. Processor config is an identifier, not a path. Roots
remain search aids rather than a filesystem sandbox. See SPEC.md §12 for all
parser/read/expansion bounds. Compiled IFS images are not supported inputs.

Terminal text reports replace Unicode control/format characters and
line/paragraph separators (categories Cc, Cf, Zl and Zp) in untrusted paths
and messages. JSON and SARIF retain exact values for machine consumers. The
package declares no runtime dependencies; setuptools is required only as its
PEP 517 build backend.


## Round 12 diagnostic and privacy bounds

All rule findings and I017 notices together retain at most 20,000 findings
and 8,388,608 message characters per analysis. Limit failures are input errors
(ValueError / CLI exit 2) with no partial CLI output. They are separate from
image findings and do not change rule codes or severities.

CLI usage errors omit supplied values for invalid choices, unknown/ambiguous
arguments and ignored explicit arguments; malformed `explain` code text also omits
the input. Bounded diagnostic identifiers remain visible. Error categories, known option names and legal choices remain.
Successful reports intentionally retain buildfile/host paths and expanded
values; these reports are not a secret-redaction boundary.
