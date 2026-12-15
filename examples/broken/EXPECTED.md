# Expected finding codes

With `QNX_STAGE` unset, the exact distinct code set is:

- `E001` — missing host payloads (including the undefined-variable path).
- `E003` — duplicate `/proc/boot/duplicate` target.
- `E008` — `.script` invokes absent `devb-eide`.
- `W001` — unknown `frobnicate` attribute.
- `E010` — `0999` is not octal permissions.
- `W011` — setuid executable owned by uid 0.
- `W009` — undefined `QNX_STAGE` variable.

There are eight findings: E001 occurs twice. Dummy `files/ok` is not a QNX
binary. Run from the repository root with `--cwd examples/broken`.
Use `env -u QNX_STAGE` on POSIX hosts for the reproducible demonstration.
