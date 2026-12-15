"""Adversarial round 5: directory drop-pattern resource bounds."""
import pytest

from ifsdoctor.analyze import _drop_patterns
from ifsdoctor.analyze import analyze
from ifsdoctor.parser import parse_buildfile
from ifsdoctor.cli import main


@pytest.mark.parametrize("count", range(257, 857))
def test_drop_pattern_count_is_bounded(count):
    with pytest.raises(ValueError, match="drop pattern count limit"):
        _drop_patterns("|".join(["*.tmp"] * count))


def test_drop_pattern_limit_accepts_boundary():
    patterns = _drop_patterns("|".join(["*.tmp"] * 256))
    assert len(patterns) == 256
    assert patterns[0] == "*.tmp"


@pytest.mark.parametrize("length", [257, 1024, 4096, 1_000_000])
def test_drop_pattern_length_is_bounded(length):
    with pytest.raises(ValueError, match="drop pattern length limit"):
        _drop_patterns("x" * length)


def test_drop_pattern_length_limit_accepts_boundary():
    assert _drop_patterns("x" * 256) == ["x" * 256]


@pytest.mark.parametrize("value,diagnostic", [
    ("|".join(["*.tmp"] * 257), "count"),
    ("x" * 257, "length"),
])
def test_hostile_drop_fails_before_directory_scan(tmp_path, monkeypatch, value, diagnostic):
    import os

    def unexpected_scan(_path):
        pytest.fail("hostile drop configuration reached directory scanning")

    monkeypatch.setattr(os, "scandir", unexpected_scan)
    parsed = parse_buildfile(f'[drop="{value}"] /image={tmp_path}')
    with pytest.raises(ValueError, match=f"drop pattern {diagnostic} limit"):
        analyze(parsed)


def test_hostile_drop_cli_has_no_partial_output(tmp_path, capsys):
    buildfile = tmp_path / "input.build"
    buildfile.write_text('[drop="' + '|'.join(['*.tmp'] * 257) + f'"] /image={tmp_path}')
    assert main(["report", str(buildfile)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "drop pattern count limit exceeded" in captured.err


def test_bounded_drop_keeps_glob_filtering_behavior(tmp_path):
    (tmp_path / "keep").write_text("content")
    (tmp_path / "remove.tmp").write_text("removed")
    parsed = parse_buildfile(f'[drop="*.tmp|*.bak"] /image={tmp_path}')
    result = analyze(parsed)
    assert [item.entry.target for item in result.flat] == ["/image/keep"]
