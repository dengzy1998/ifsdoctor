# QEMU aarch64 image description

Expected: **zero findings**, including zero errors and warnings. This example
exercises the virtual bootstrap, startup modifiers, environment assignments,
image links, a configuration inline file, and compressed data estimation.

```sh
# Run from the repository root.
PYTHONPATH=src python3 -m ifsdoctor check examples/qemu-aarch64/qemu-aarch64.build --cwd examples/qemu-aarch64
PYTHONPATH=src python3 -m ifsdoctor report examples/qemu-aarch64/qemu-aarch64.build --cwd examples/qemu-aarch64 --format json
```

All host binary payloads in `files/` are small dummy text files. They test the
analyzer and cannot boot QNX. The startup name and serial-driver arguments
are illustrative: the real QEMU BSP determines the supported startup binary,
console driver, options, and launch command. Follow
[the pending verification checklist](../../ON-QNX-VERIFICATION.md) to prepare a
separate real-payload buildfile. No SDP build or QEMU boot is claimed here.
