"""Round 11: supply-chain metadata, diagnostic privacy, and seeded fuzzing."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tomllib

import pytest

from ifsdoctor.analyze import analyze
from ifsdoctor.cli import main
from ifsdoctor.parser import BuildfileSyntaxError, parse_buildfile


ROOT = Path(__file__).resolve().parents[1]


def test_oserror_diagnostic_does_not_echo_buildfile_path(tmp_path, monkeypatch, capsys):
    """A failing open reports the reason, never the supplied host pathname."""
    path = tmp_path / "ci-secret-token-7f2a.build"
    real_open = os.open

    def reject(filename, *args, **kwargs):
        if os.fspath(filename) == str(path):
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(filename, *args, **kwargs)

    monkeypatch.setattr(os, "open", reject)
    assert main(["check", str(path)]) == 2
    error = capsys.readouterr().err
    assert error.startswith("ifsdoctor: Permission denied")
    assert str(path) not in error


def test_invalid_utf8_diagnostic_is_stable_and_path_free(tmp_path, capsys):
    path = tmp_path / "private-input.build"
    path.write_bytes(b"\xff")
    assert main(["check", str(path)]) == 2
    error = capsys.readouterr().err
    assert error.strip() == "ifsdoctor: invalid utf-8 decode"
    assert str(path) not in error


@pytest.mark.parametrize("definition", ["BAD-NAME=credential-sentinel-91c", "credential-sentinel-91c"])
def test_invalid_define_diagnostic_does_not_echo_value(definition, capsys):
    with pytest.raises(SystemExit) as exit_error:
        main(["check", "not-opened.build", "--define", definition])
    assert exit_error.value.code == 2
    error = capsys.readouterr().err
    assert "invalid --define; expected NAME=VALUE" in error
    assert "credential-sentinel-91c" not in error


def test_build_metadata_has_no_runtime_or_executable_hooks():
    metadata = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert metadata["build-system"]["requires"] == [
        "setuptools==78.1.1; python_version < '3.10'",
        "setuptools==84.1.0; python_version >= '3.10'",
    ]
    assert metadata["project"].get("dependencies", []) == []
    assert "dynamic" not in metadata["project"]
    assert not (ROOT / "setup.py").exists()
    assert not (ROOT / "setup.cfg").exists()


def _fuzz_case(seed: int) -> str:
    """Produce bounded, deterministic cases spanning parser state transitions."""
    mode = seed % 16
    name = f"item{seed:x}"
    if mode == 0:
        return f"[+optional search=dir{seed % 7}] /{name}=missing-{seed}\n"
    if mode == 1:
        return f"[prefix=/opt/{seed % 11}] {name}\\\n  =host-{seed}\n"
    if mode == 2:
        return f"[uid={seed % 65536} perms={seed % 2 and '0755' or '0644'}] /{name}={{\nbody {seed}\n}}\n"
    if mode == 3:
        return f"[+script] /script={{\nA=one B=two missing-{seed}\n}}\n"
    if mode == 4:
        return f"[virtual=aarch64le] .boot={{\nstartup-{seed}\nPATH=/proc/boot procnto-smp\n}}\n"
    if mode == 5:
        return f"[drop=*.tmp|*.bak] /image-{seed}=missing\n"
    if mode == 6:
        return f"/target-{seed}=host=with=equals\n/target-{seed}=other\n"
    if mode == 7:
        return f"[search=$UNSET{seed}] /{name}=payload\n"
    if mode == 8:
        return f"[type=link] /{name}=../other-{seed}\n"
    if mode == 9:
        return f"[?uid=0 -optional] {name}\n[+optional] {name}-again\n"
    if mode == 10:
        return f"[unknown{seed}=x] [second] {name}\n"
    if mode == 11:
        return f'"/target {seed}"="host {seed}"\n'
    if mode == 12:
        return f"[search=one:two] {name}\\\\\nnext-{seed}\n"
    if mode == 13:
        return f"[uid=\"unterminated-{seed}] /{name}=x\n"
    if mode == 14:
        return f"/bad-{seed}=\x00\n"
    return f"# comment-{seed}\n\n[{'+compress' if seed % 2 else '-compress'}] /{name}=missing\n"


@pytest.mark.parametrize("seed", range(3867))
def test_seeded_hostile_buildfiles_are_total(seed):
    """Fuzzed syntax may be rejected, but must never escape the public errors."""
    source = _fuzz_case(seed)
    try:
        parsed = parse_buildfile(source, source_name=f"fuzz-{seed}", env={"UNSET": ""})
        result = analyze(parsed, cwd=".", env={"UNSET": ""})
        assert len(result.flat) <= len(parsed.entries) + 1
        assert all(isinstance(entry.target, str) for entry in parsed.entries)
    except (BuildfileSyntaxError, ValueError, OSError):
        # Malformed quotes, NUL paths, and bounded host searches are expected
        # input failures. Unexpected exception classes fail this test.
        pass

