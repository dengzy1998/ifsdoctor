# Build dependency review — round 12 — 2026-12-02

The runtime has no third-party dependencies, network clients, buildfile hook
execution or dynamic metadata. `filter=`, `linker=` and `module=` are data for
static analysis; they are never executed. The PEP 517 backend remains a supply
chain trust boundary. No dependency is downloaded by normal analysis.

## Selected build requirements

- Python 3.10+: exact `setuptools==84.1.0`.
- Python 3.9: exact `setuptools==78.1.1` compatibility branch. This is **not** a
  claim that this older version is free of advisories. Prefer a modern build
  interpreter. Python runtime compatibility remains `>=3.9`.

The original `70.1.0` pin is affected by the PyPA `PackageIndex` URL-derived
path traversal advisory, CVE-2025-47273 / GHSA-5rjg-fvgr-3xxf, fixed in 78.1.1.
It concerns a deprecated downloader; no reachability through this project's
static analyzer or declared backend configuration was demonstrated.

The live, version-specific PyPI JSON for 78.1.1 additionally lists
CVE-2026-59890 / GHSA-h35f-9h28-mq5c (Unicode-normalization exclusion bypass in
macOS source distributions) and GHSA-xmj3-9gf7-h52w (Windows legacy wheel
installation namespace-path escape). These remain residual risks in the
Python 3.9 fallback. The current project contains no MANIFEST.in exclusion
rules and does not perform legacy wheel installation; that scope assessment
is not a universal mitigation for those upstream defects.

PyPA's manifest advisory page says no patched release, while PyPI's registry
record names 83.0.0 as fixed; this disagreement is preserved rather than
silently treating one source as definitive. PyPA identifies 84.1.0 as fixing
the Windows issue. PyPI lists no advisories for 84.1.0 and requires Python
>=3.10 for that release; 78.1.1 requires >=3.9. Absence in registry metadata is
not proof of absence of vulnerabilities. The chosen pins are deliberate
reviewed versions, not a claim to be the latest releases.

## Optional artifact hash enforcement

`requirements-build.txt` locks the published universal-wheel SHA-256 for each
marker-selected backend, disallows source distributions, and is intended for
a clean, disposable build environment. Example commands (not executed here):

```sh
python3 -m venv .venv-build
.venv-build/bin/python -m pip install --require-hashes --no-deps -r requirements-build.txt
.venv-build/bin/python -m pip wheel --no-build-isolation --no-deps --no-index --wheel-dir dist .
```

Do not preinstall arbitrary backend dependencies into that environment.
Ordinary `pip install .` build isolation reads `pyproject.toml`, **not** this
hash lock. Hashes establish expected artifact identity against the reviewed
registry values, not author trust, provenance or a signed release guarantee.
No backend wheel was downloaded or hashed locally: direct HTTPS from the
execution host returned `Operation not permitted`. The registry and advisory
pages were read through the available web tool. The local setuptools is
68.1.2, below either pin, so no compatible isolated package build or wheel
installation was validated. Source-host tests do not substitute for that
unperformed package-build check. Nothing was published or deployed.

## Primary sources consulted

- https://github.com/pypa/setuptools/security/advisories/GHSA-5rjg-fvgr-3xxf
- https://github.com/pypa/setuptools/security/advisories/GHSA-h35f-9h28-mq5c
- https://github.com/pypa/setuptools/security/advisories/GHSA-xmj3-9gf7-h52w
- https://pypi.org/pypi/setuptools/78.1.1/json
- https://pypi.org/pypi/setuptools/84.1.0/json

Wheel SHA-256 values recorded from those registry records:

- 78.1.1: `c3a9c4211ff4c309edb8b8c4f1cbfa7ae324c4ba9f91ff254e3d305b9fd54561`
- 84.1.0: `5231689c6ac8156cd155cfb98c3fd6fb252c3e7e9bd3d78b64d3c55f132624c9`

## Phase-2 local reconciliation

The original root's SECRET-DEPENDENCY-AUDIT.md describes an obsolete floating
backend. This copy already carries the round-12 exact backend pins and wheel
hashes above. Phase 2 additionally pins the observed Linux / Python 3.11+ test
environment in requirements-test.txt. Those test artifacts have not been
downloaded or hash-verified; this is version selection, not artifact attestation.
