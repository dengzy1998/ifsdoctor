# ifsdoctor

`ifsdoctor` is a pre-flight analyzer for QNX 8.0 `mkifs` buildfiles. It parses
image entries and effective attributes, resolves host payloads, checks boot
structure and security smells, and estimates image size. It runs on a host
with Python 3.9+ and has **zero runtime dependencies**.

## Why

`mkifs` can fail late when a payload is absent or a search path is wrong.
An early, repeatable check helps catch these mistakes before an image build.
Boot images are safety-relevant artifacts; these checks aid review but are
not a safety certification, runtime test, or replacement for `mkifs`.

## Install

```sh
python3 -m pip install .
ifsdoctor --version
```

The project has no runtime dependencies. Isolated package builds use the pinned
build-only requirements from `pyproject.toml`: `setuptools==84.1.0` on Python
3.10+ and the compatibility pin `setuptools==78.1.1` on Python 3.9.
The older branch still has documented residual advisories; see
[SUPPLY-CHAIN.md](docs/SUPPLY-CHAIN.md). Source-checkout execution needs neither
backend. Hash-verified backend bootstrap instructions are in that document;
ordinary isolated builds do not automatically use the optional hash lock.

Or run directly from a checkout without installing:

```sh
PYTHONPATH=src python3 -m ifsdoctor --version
```

The commands below use this second form. `PYTHONPATH=src` is POSIX shell
syntax; on PowerShell use `$env:PYTHONPATH="src"` before running Python.

## Quickstart

Run these commands from the repository root:

```sh
PYTHONPATH=src python3 -m ifsdoctor check examples/minimal/minimal.build --cwd examples/minimal
PYTHONPATH=src python3 -m ifsdoctor report examples/qemu-aarch64/qemu-aarch64.build --cwd examples/qemu-aarch64
env -u QNX_STAGE PYTHONPATH=src python3 -m ifsdoctor check examples/broken/broken.build --cwd examples/broken
PYTHONPATH=src python3 -m ifsdoctor report examples/qemu-aarch64/qemu-aarch64.build --cwd examples/qemu-aarch64 --format json
```

Minimal and qemu-aarch64 yield **zero findings**. Broken yields eight
findings with exactly seven distinct codes: E001, E003, E008, E010, W001,
W009, W011, as listed in [EXPECTED.md](examples/broken/EXPECTED.md).
The broken check intentionally exits 1. `--cwd` controls host resolution;
it defaults to the process working directory, not the buildfile's directory.

**The examples contain dummy host files.** Their text payloads make analyzer
behavior reproducible without the SDP; they are not bootable images. Real
SDP/QEMU verification is **NOT YET RUN**. See
[ON-QNX-VERIFICATION.md](ON-QNX-VERIFICATION.md).

## Command reference

```text
ifsdoctor --version
ifsdoctor check BUILD_FILE [options]
ifsdoctor report BUILD_FILE [options]
ifsdoctor explain CODE
ifsdoctor diff OLD.build NEW.build [options]
```

| Option | Meaning / default |
| --- | --- |
| `--root DIR` | Add a rootdir containing QNX processor subdirectories; repeatable |
| `--processor CPU` | Resolution CPU, before `PROCESSOR` environment or `aarch64le` |
| `--define NAME=VALUE` | Explicit build variable; repeatable, last value wins |
| `--format text\|json\|sarif` | Output format for check/report; diff accepts text/json; default `text` |
| `--fail-on error\|warning\|info\|never` | Failure threshold; default `error` |
| `--compress-ratio FLOAT` | Compressed-size multiplier, finite and non-negative; default `0.55` |
| `--cwd DIR` | Host resolution directory; default process cwd |

`check` emits findings and one summary line. `report` adds the full header
and a file table. Either can emit the same deterministic JSON schema, with
`tool`, `version`, `buildfile`, `summary`, `findings`, and `files` keys. File
order follows the buildfile (directory contents use a sorted traversal);
findings sort by source line then code, with line-less findings last.
Unresolved sizes and host paths are JSON `null`, not zero or guessed paths.

`explain` prints a code's severity, title and rationale from the rule registry.
Codes are case-insensitive: `ifsdoctor explain e001` explains the missing-host
payload diagnostic. Unknown codes exit 2 and list all valid finding codes.

`diff` analyzes both files with the same roots, processor, definitions,
resolution directory and compression ratio. It shows added/removed image
targets, changed estimated payload sizes, total estimated size delta, and
added/resolved findings. Findings match by code and target, ignoring line
numbers and messages; each identity is reported once. Target lists are sorted.
Unknown sizes remain `null`; duplicate targets have their payload sizes summed
(or remain unknown if any duplicate's size is unknown). Directory contents
are compared as flattened image targets.

```sh
PYTHONPATH=src python3 -m ifsdoctor explain E001
PYTHONPATH=src python3 -m ifsdoctor diff old.build new.build --format json
PYTHONPATH=src python3 -m ifsdoctor check examples/broken/broken.build --cwd examples/broken --format sarif
```

Diff JSON has `added`, `removed`, `size_changed` (target/old/new), `total_old`,
`total_new`, `findings_added` and `findings_resolved` keys. Added/removed targets
are strings; findings contain code, severity, target and message. Totals include
the usual per-file overhead. Diff exits 0 on completed comparisons even when
findings exist; `--fail-on` does not affect it. Input and usage errors exit 2.

`check` and `report` support SARIF 2.1.0 for code-scanning tools. The log includes
every registered rule and one result per finding, with severity levels mapped
to error/warning/note, the buildfile URI and source line when known. SARIF uses
the same failure threshold as text and JSON output.

| Exit | Meaning |
| --- | --- |
| 0 | No finding at or above the selected threshold |
| 1 | Finding at or above threshold (`error > warning > info`) |
| 2 | Usage error, unreadable/invalid UTF-8 input, or buildfile syntax error |

The finding thresholds above apply to `check` and `report`.
`--fail-on never` still exits 2 on input errors. Estimates sum payload
estimates plus 128 bytes per flattened file, including inline files and
links, with directory containers excluded to avoid double-counting. These
numbers are heuristics, not actual IFS sizes.

## Rules summary

| Code | Meaning |
| --- | --- |
| W001 | Unknown buildfile attribute |
| E001 | Required host payload not found |
| I002 | Optional host payload not found |
| E003 | Duplicate image target without later `+dupignore` |
| E004 | No `virtual=` or `physical=` bootstrap |
| E005 | Inline bootstrap has no procnto program |
| W006 | First bootstrap program is not startup |
| W007 | No `+script` entry |
| E008 | Inline startup script invokes an absent program |
| W009 | Undefined variable used during parsing |
| E010 | Invalid attribute value |
| W011 | Setuid or setgid permissions |
| W012 | World-writable executable or `/proc/boot` file |
| W013 | Link destination absent from image |
| W014 | Raw estimated payload larger than 1 MiB |
| W015 | Uncompressed bootstrap inline content at least 4 KiB (proxy) |
| I016 | Size summary only; never a finding |
| I017 | Directory expansion capped at 10,000 files |

See [docs/RULES.md](docs/RULES.md) for triggers, references and documented
simplifications, and [docs/TUTORIAL.md](docs/TUTORIAL.md) for a repair codelab.

## QNX connection

The input grammar, attribute set and host search model specifically address
QNX 8.0 `mkifs` image buildfiles. This is tooling intended to analyze the
inputs used to build QNX 8.0 target images; its QNX connection is the analyzed
artifact and workflow. The authoritative background is the official
[QNX 8.0 mkifs reference](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html)
and [Buildfile syntax](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles/buildfile_syntax.html).
Version 0.1.0 implements the subset and search precedence defined in SPEC.md;
it does not claim to reproduce every `mkifs` behavior. In particular,
bootstrap program payloads and inline script variables are not resolved or
expanded by the analyzer. A clean report does not prove an image boots.

## Build and run instructions (hackathon)

- **QNX version:** 8.0 target image buildfiles.
- **Tool platform:** Linux host; stdlib Python implementation is intended for
  macOS/Windows too; those platforms have not been runtime-tested. Validation is on Linux.
- **Target platforms analyzed:** QNX targets including QEMU aarch64 and
  x86_64 image descriptions.
- **Toolchain:** Python 3.9+; interpreter-specific setuptools pins for isolated builds,
  pytest for tests. The project has no runtime dependencies.
- **QNX SDP:** not required to run ifsdoctor. QNX SDP 8.0 plus the appropriate
  QEMU BSP is required only for the optional
  [SDP/QEMU verification pass](ON-QNX-VERIFICATION.md).

## Development

For the reviewed Linux / Python 3.11+ test environment, install the exact versions
in `requirements-test.txt` (`python3 -m pip install -r requirements-test.txt`),
then run from the project root, without installing ifsdoctor:

```sh
python3 -m pytest --basetemp="$PWD/.pytest-tmp"
```

`pyproject.toml` adds `src` to pytest's import path. See
[DEMO-SCRIPT.md](DEMO-SCRIPT.md) for a terminal demo under three minutes.

## License

MIT; see [LICENSE](LICENSE). No QNX binaries are distributed in the fixtures.

## Input and resource limits

The CLI accepts regular UTF-8 mkifs buildfiles up to 4 MiB, rejects NUL-containing
binary inputs and does not inspect compiled IFS images. It opens inputs in
nonblocking mode, verifies the opened file descriptor is regular, and reads at
most 4 MiB plus one byte; this prevents FIFO waits and pathname swap races.
The parser API separately allows up to 4,194,304 characters and 200,000
physical lines. Parsing is limited to 8,388,608 expanded characters, 200,000 variable uses,
10,000 entries, 10,000 explicit attributes and 100,000 effective attribute copies.
Directory expansion additionally charges parsed-entry and retained-child
attribute slots against a shared 100,000-slot analysis ceiling before copying.
Limit violations are input errors (CLI exit 2), without partial reports.

Directory traversal visits at most 20,000 children across one analysis, including
empty directories and excluded files. Unreadable directories are input errors.
The existing 10,000-file per-directory cap still emits I017. Nested symlinks are
skipped. These limits bound work; lookup roots are not containment boundaries:
explicit absolute/parent host paths and explicit source symlinks can resolve
outside a root. Processor config must be a 1–64 character CPU identifier without
path separators. Host lookup is also bounded to 256 search roots/components,
4,096 characters per configured path, 4 MiB per expanded host candidate,
20,000 candidate paths and 8 MiB of aggregate candidate-path text per
analysis. See SPEC.md for details.

## Validation status

Host-side validation on Linux / Python 3.12: the bundled test suite passes
(see `tests/`). Real QNX SDP 8.0 `mkifs` build and QEMU boot are **not yet
run**; they require a QNX Everywhere account and the matching QEMU BSP.
See [ON-QNX-VERIFICATION.md](ON-QNX-VERIFICATION.md) for the exact checklist.
The examples use dummy payloads and are not bootable images.
