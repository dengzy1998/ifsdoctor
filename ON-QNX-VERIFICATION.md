# QNX SDP 8.0 / QEMU verification checklist

**NOT YET RUN — requires the entrant's QNX Everywhere account.**
Only the Linux host analyzer and dummy-file fixtures are validated here.
Do not label a clean ifsdoctor report as a successful mkifs build or QNX boot.
Record the SDK/BSP versions, exact commands, exit codes and console log during
this pass. AArch64 requires the matching QEMU BSP, not just generic files
from the base SDK. Startup names, serial hardware and launch options depend
on that BSP; the checked-in example is an analysis fixture.

References: [QNX 8.0 mkifs](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html),
[QNX 8.0 bootstrap](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles/nto_bootstrap.html),
[QNX 8.0 mkqnximage](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkqnximage.html),
[QNX Everywhere](https://www.qnx.com/products/qnx-everywhere/),
[QEMU Arm system emulation](https://www.qemu.org/docs/master/system/target-arm.html).

## 1. Acquire and initialize the toolchain

- [ ] Sign in to QNX Everywhere, obtain the QNX Software Center, and install
  **QNX SDP 8.0** using the account and license offered there.
- [ ] Install the QNX BSP/target package for the QEMU aarch64 `virt` machine.
  Read its release notes and build/boot instructions. Record exact package
  versions. If the required BSP is unavailable, keep this pass pending.
- [ ] Install `qemu-system-aarch64` on the host using the BSP-supported
  version. Use Linux for this procedure. Source the SDP environment script
  (adjust the installation path if needed):

  ```sh
  . "$HOME/qnx800/qnxsdp-env.sh"
  command -v mkifs
  command -v qcc
  qemu-system-aarch64 --version
  printf 'QNX_HOST=%s\nQNX_TARGET=%s\n' "$QNX_HOST" "$QNX_TARGET"
  export PROCESSOR=aarch64le
  ```

## 2. Prepare a separate real-payload buildfile

- [ ] From the repository root, create the verification workspace:

  ```sh
  mkdir -p build/verification
  cp examples/qemu-aarch64/qemu-aarch64.build build/verification/qemu-aarch64.build
  cp examples/qemu-aarch64/files/banner.txt build/verification/banner.txt
  export IFS_VERIFY_DIR="$PWD/build/verification"
  ```

- [ ] Replace the dummy search roots with real SDP paths, and retain only
  the banner as local data:

  ```sh
  python3 - <<'PY'
  from pathlib import Path
  p = Path('build/verification/qemu-aarch64.build')
  text = p.read_text().replace(
      '[search=files]',
      '[search=${QNX_TARGET}/aarch64le/sbin:${QNX_TARGET}/aarch64le/usr/sbin:${QNX_TARGET}/aarch64le/boot/sys:${QNX_TARGET}/aarch64/boot/sys:${QNX_TARGET}/aarch64le/bin:${QNX_TARGET}/aarch64le/usr/bin:${QNX_TARGET}/aarch64le/lib:${QNX_TARGET}/aarch64le/lib/dll:${QNX_TARGET}/aarch64le/usr/lib]')
  text = text.replace('files/banner.txt', 'banner.txt')
  p.write_text(text)
  PY
  ```

- [ ] Adapt `.boot` to the installed BSP's known-working aarch64 QEMU
  buildfile: replace illustrative `startup-qemu-aarch64` with that BSP's
  startup program and arguments (often named `startup-qemu-virt`; confirm,
  don't assume). Use its required `virtual=` format, procnto variant, loader
  setup, and required libraries. Build/install the BSP startup into its
  documented root if it isn't in `QNX_TARGET`; supply that root to both
  tools with `--root` / `-r`.
- [ ] Replace illustrative `devc-ser8250` invocations and entries with the
  actual BSP's serial driver and options, and update `reopen` to its device.
  Include the BSP's runtime-loader links and shared-library dependencies.
  The analyzer does not validate ELF dependencies or driver compatibility.
- [ ] Keep `echo ifsdoctor startup script reached` inside `.script` after
  `reopen`, and a BSP-compatible interactive shell. Compare against the
  working BSP buildfile before proceeding. No binary from `examples/.../files`
  should be present in the real image.

## 3. Pre-flight and run real mkifs

- [ ] Run the analyzer using real roots. From the repo root:

  ```sh
  PYTHONPATH=src python3 -m ifsdoctor report build/verification/qemu-aarch64.build --cwd build/verification --processor aarch64le --fail-on warning --format json > build/verification/ifsdoctor.json
  echo "ifsdoctor exit=$?"
  ```

  Inspect findings, resolve genuine issues, and document any limitations
  exposed by the BSP buildfile. Do not modify the known-attribute table just
  to accept script modifiers. A different real BSP may require language
  features beyond the documented v0.1.0 subset.
- [ ] Run `mkifs` itself; capture its actual return status without hiding
  it behind `tee`. This uses the cwd for the adapted banner and search paths:

  ```sh
  (
    cd build/verification || exit 2
    mkifs -v qemu-aarch64.build qemu-aarch64.ifs > mkifs.log 2>&1
  )
  mkifs_status=$?
  cat build/verification/mkifs.log
  printf 'mkifs exit=%s\n' "$mkifs_status"
  test "$mkifs_status" -eq 0
  ls -l build/verification/qemu-aarch64.ifs
  ```

  Add `-r /actual/bsp/install/root` when required, and use the identical root
  in ifsdoctor. Compare actual IFS size to the heuristic, without claiming
  exact agreement. `mkifs` also resolves programs referenced in `.boot`;
  ifsdoctor intentionally does not.

## 4. Boot with the matching QEMU BSP

- [ ] First boot the BSP's unmodified reference image with its documented
  command. This separates emulator/BSP setup from the adapted image.
- [ ] Use that same machine, CPU, RAM, firmware/loader, serial, and devices
  to boot the newly built IFS. If the BSP specifically supports a raw IFS
  passed via `-kernel` on QEMU `virt`, the direct-boot command shape is:

  ```sh
  qemu-system-aarch64 -machine virt -cpu cortex-a57 -m 1024 -nographic \
    -kernel "$IFS_VERIFY_DIR/qemu-aarch64.ifs" \
    2>&1 | tee "$IFS_VERIFY_DIR/qemu-console.log"
  ```

  **This is a conditional command template, not a verified universal boot
  recipe.** If the BSP uses ELF, firmware, a disk image or a different
  memory map, use its exact documented launch/packaging procedure instead;
  renaming a raw image cannot convert formats. Preserve the final command
  alongside the log. Do not report success if only the reference image boots.
- [ ] Confirm the console shows `ifsdoctor startup script reached` from
  the adapted `.script` and an interactive QNX shell. On that target run:

  ```sh
  uname -a
  ls /proc/boot
  cat /etc/system/config.txt
  ```

- [ ] Save `qemu-console.log`, `mkifs.log`, the adapted buildfile, real-file
  resolution report, BSP/SDP versions and final QEMU command. Capture footage
  showing the target console. QEMU's monitor escape/exit depends on the
  chosen console setup (commonly Ctrl-A then X with `-nographic`).

## 5. Evidence and status update

- [ ] Check that proprietary SDK binaries and credentials are excluded from
  public artifacts. Share only material permitted by the installed license.
- [ ] Add a dated verification result with the real command outputs and
  artifact checksums. Update this file and BUILD-LOG.md only after the run.
- [ ] Until those logs exist, retain **NOT YET RUN** and describe the demo
  accurately as a host analyzer demonstration.
