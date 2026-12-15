# ifsdoctor terminal demo — 2 minutes 45 seconds

Host demo only: make no claim of an SDP build or target boot. Use terminal
capture, narration and your own screen content; no third-party music or
logos. Keep the full video under three minutes. Run from the repo root.

## Preparation (before recording)

```sh
export PYTHONPATH="$PWD/src"
unset QNX_STAGE
mkdir -p build/demo
cp -R examples/broken/. build/demo/
python3 -m ifsdoctor --version
```

Use a readable terminal font and ensure commands fit the capture area.
The demo copy must be fresh so the live repair is visible.

## 0:00–0:20 — Problem and scope

Say: “Missing host files and broken startup commands can surface late in an
image build. ifsdoctor checks QNX 8.0 mkifs buildfiles on the host before
mkifs runs. Today's payloads are reproducible dummy fixtures.”

```sh
cat examples/broken/broken.build
```

## 0:20–0:55 — Diagnose a broken image description

```sh
python3 -m ifsdoctor check build/demo/broken.build --cwd build/demo
echo "exit=$?"
```

Point to E001, E003, E008 and the permission/undefined-variable warnings.
Say: “Eight findings, seven distinct codes. The source line, image target
and search paths connect the failure to its cause. Exit 1 can stop CI.”

## 0:55–1:20 — Fix one finding live

```sh
cp build/demo/files/ok build/demo/files/not-present
python3 -m ifsdoctor check build/demo/broken.build --cwd build/demo
```

Point out that the bare missing payload now resolves through `search=files`:
there are seven findings. Other errors intentionally remain. Explain that
the codelab walks through every remaining fix.

## 1:20–2:00 — Clean QEMU-oriented fixture and estimate

```sh
python3 -m ifsdoctor report examples/qemu-aarch64/qemu-aarch64.build --cwd examples/qemu-aarch64 --fail-on warning
echo "exit=$?"
```

Show zero findings, resolved file paths, link and inline entries, and the
compressed data estimate. Say: “This describes an aarch64 boot image using
QNX attributes. It uses dummy files; this host report does not prove a boot.”

## 2:00–2:30 — Machine-readable CI result

```sh
python3 -m ifsdoctor check examples/qemu-aarch64/qemu-aarch64.build --cwd examples/qemu-aarch64 --format json > build/demo/ci.json
python3 -m json.tool build/demo/ci.json
```

Point to versioned tool metadata, summary, empty findings, and file records.
Mention selectable error/warning/info thresholds and zero runtime dependencies.

## 2:30–2:45 — Close honestly

```sh
head -n 18 ON-QNX-VERIFICATION.md
```

Say: “Pre-flight checks make image inputs easier to review before mkifs.
The next step is real SDP and QEMU confirmation, explicitly marked pending
in the checklist. The tutorial, tests and MIT source are included.”
