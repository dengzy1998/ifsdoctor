# Minimal x86_64 image description

This fixture illustrates a bootstrap, startup script, host files, and a valid
image link. Expected analyzer result: **zero findings**. The files in `files/`
are text placeholders, so this fixture is not a bootable QNX image as shipped.

From the repository root:

```sh
PYTHONPATH=src python3 -m ifsdoctor check examples/minimal/minimal.build --cwd examples/minimal
PYTHONPATH=src python3 -m ifsdoctor report examples/minimal/minimal.build --cwd examples/minimal
```

Host search paths are relative to `--cwd`, not the buildfile's directory.
Real startup and procnto programs are referenced inside `.boot`; the analyzer
does not resolve programs embedded in bootstrap content. See
../../ON-QNX-VERIFICATION.md before attempting an SDP build.
