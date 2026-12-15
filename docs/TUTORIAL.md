# Pre-flight your QNX 8.0 boot image with ifsdoctor

This host-only codelab takes a deliberately broken image description to zero
findings. You need Python 3.9+ and a POSIX shell. No QNX SDP or target hardware
is required. Dummy payloads are for analysis only; a clean lint is not a boot.

## 1. Install from source

Open a terminal at the repository root. Install the command, or use the
source form shown throughout this tutorial:

```sh
python3 -m pip install .
export PYTHONPATH="$PWD/src"
python3 -m ifsdoctor --version
```

Expected version: `0.1.0`. To skip installation, run only the `export` and
version commands. All remaining commands assume this same terminal and cwd.

## 2. Run the deliberately broken example

```sh
unset QNX_STAGE
python3 -m ifsdoctor check examples/broken/broken.build --cwd examples/broken
echo "exit=$?"
python3 -m ifsdoctor report examples/broken/broken.build --cwd examples/broken
```

Both analyses intentionally exit 1. Expect 5 errors, 3 warnings, 0 infos:
eight findings with exactly the code set listed in
[EXPECTED.md](../examples/broken/EXPECTED.md). Read each finding:

| Code | What happened | Planned repair |
| --- | --- | --- |
| E001 (twice) | `not-present` and an expanded missing path cannot resolve | Supply both referenced files |
| E003 | `/proc/boot/duplicate` is declared twice | Give the second entry its own image target |
| E008 | Script invokes `devb-eide` without an entry | Add its payload entry |
| W001 | `frobnicate` is not a known attribute | Remove the misspelled/unsupported attribute |
| E010 | `0999` is not valid octal permissions | Use `0755` |
| W011 | File requests setuid `04755` | Remove unnecessary privilege with `0755` |
| W009 | `QNX_STAGE` is undefined | Supply an explicit build environment variable |

The bootstrap and `.script` are present, so E004/E005/W007 are absent.
Startup modifiers such as `[+session]` belong inside script contents; they
are not buildfile attributes to add to the known-attribute table.

## 3. Make a disposable working copy

Keep the original failing fixture for regression tests:

```sh
mkdir -p build/tutorial
cp -R examples/broken/. build/tutorial/
```

All repairs below affect only `build/tutorial/`. Use a text editor if you
prefer; the Python commands make the exact changes reproducible.

## 4. Fix missing payloads and the undefined variable

The normal bare-name search can find `files/not-present` through the
persistent `[search=files]`. The staged reference uses an absolute host
directory supplied through `--define`:

```sh
cp build/tutorial/files/ok build/tutorial/files/not-present
mkdir -p build/tutorial/stage
cp build/tutorial/files/ok build/tutorial/stage/not-present
python3 -m ifsdoctor check build/tutorial/broken.build --cwd build/tutorial --define "QNX_STAGE=$PWD/build/tutorial/stage"
```

E001 and W009 are gone. Exit 1 is still expected because other errors remain.
These copies are dummy payloads; use real SDK files in a production image.

## 5. Give the duplicate a distinct target

```sh
python3 - <<'PY'
from pathlib import Path
p = Path('build/tutorial/broken.build')
text = p.read_text()
needle = '/proc/boot/duplicate=files/ok'
start = text.index(needle, text.index(needle) + len(needle))
text = text[:start] + text[start:].replace(needle, '/proc/boot/duplicate-2=files/ok', 1)
p.write_text(text)
PY
```

E003 is now resolved. `+dupignore` could suppress later duplicate diagnostics,
but distinct targets express the intent of this exercise directly.

## 6. Add the program that the startup script invokes

```sh
cp build/tutorial/files/ok build/tutorial/files/devb-eide
printf '\ndevb-eide\n' >> build/tutorial/broken.build
```

E008 checks startup invocations against image entries. A file existing on the
host alone is insufficient: it also needs an image entry, as added here.

## 7. Repair the attributes and privilege request

```sh
python3 - <<'PY'
from pathlib import Path
p = Path('build/tutorial/broken.build')
text = p.read_text().replace('[frobnicate=3] ', '')
text = text.replace('perms=0999', 'perms=0755')
text = text.replace('perms=04755', 'perms=0755')
p.write_text(text)
PY
python3 -m ifsdoctor check build/tutorial/broken.build --cwd build/tutorial --define "QNX_STAGE=$PWD/build/tutorial/stage" --fail-on warning
echo "exit=$?"
```

Expected: **0 errors, 0 warnings, 0 infos; exit 0**. W001, E010, W011 are
resolved. The per-line permissions do not leak to the later entries.

## 8. Inspect the estimate and JSON

```sh
python3 -m ifsdoctor report build/tutorial/broken.build --cwd build/tutorial --define "QNX_STAGE=$PWD/build/tutorial/stage"
python3 -m ifsdoctor report build/tutorial/broken.build --cwd build/tutorial --define "QNX_STAGE=$PWD/build/tutorial/stage" --format json > build/tutorial/report.json
python3 -m json.tool build/tutorial/report.json
```

The file table shows each image target, resolved host path and payload size.
The estimate adds 128 bytes per flattened file. Compression uses a fixed
ratio (default 0.55) and rounding up; it is not an actual mkifs image size.
I016 is summary data, so the clean JSON `findings` remains `[]`.

For the independent aarch64 example:

```sh
python3 -m ifsdoctor report examples/qemu-aarch64/qemu-aarch64.build --cwd examples/qemu-aarch64 --fail-on warning
```

This should also have zero findings, using its own dummy payloads.

## 9. Add the check to CI

Run from the checkout root after making Python and pytest available:

```sh
python3 -m pytest
PYTHONPATH=src python3 -m ifsdoctor check examples/qemu-aarch64/qemu-aarch64.build --cwd examples/qemu-aarch64 --fail-on warning --format json > ifsdoctor-report.json
```

Configure your CI to retain `ifsdoctor-report.json` as an artifact, including
on failure. Exit contract: 0 means no finding at the selected threshold,
1 means a finding met the threshold, 2 means bad usage/input (including
unreadable input, invalid UTF-8, malformed bracket or inline block).
The default `--fail-on error` permits warnings; `warning` also fails on
warnings, `info` on any finding, and `never` suppresses finding failures but
still returns 2 for invalid input. A JSON report does not change the exit code.

## 10. Confirm with the real QNX tools

Follow [ON-QNX-VERIFICATION.md](../ON-QNX-VERIFICATION.md). Install QNX SDP
8.0 and the correct QEMU BSP, replace dummy files and illustrative startup
names with real BSP content, run `mkifs -v`, then boot the result and capture
the script marker. That pass is **NOT YET RUN** and requires the entrant's
QNX Everywhere account. Keep actual logs before asserting bootability.
