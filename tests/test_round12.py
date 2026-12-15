"""Round 12: strict privacy, diagnostic budgets, config oracles, supply chain."""
from __future__ import annotations

import importlib
import json
from pathlib import Path
import re
import random
import tomllib

import pytest

from ifsdoctor.analyze import analyze
from ifsdoctor.cli import main
from ifsdoctor.diff import compare_analyses, render_diff_json
from ifsdoctor.parser import BuildfileSyntaxError, parse_buildfile
from ifsdoctor.report import render_json, render_sarif, render_text

ROOT = Path(__file__).resolve().parents[1]
RULES = importlib.import_module("ifsdoctor.rules")
BACKENDS = [
    "setuptools==78.1.1; python_version < '3.10'",
    "setuptools==84.1.0; python_version >= '3.10'",
]


def _usage_case(mode, token):
    commands = ["check", "report", "diff"]
    command = commands[mode % 3]
    args = [command, "not-opened.build"]
    if command == "diff":
        args.append("new-not-opened.build")
    variant = mode // 3
    tail = [
        ["--format", token],
        ["--fail-on", token],
        ["--unknown=" + token],
        [token],
        ["--define=" + token],
        ["--compress-ratio", token],
        ["--c=" + token],
        ["--help=" + token],
    ][variant]
    return args + tail


@pytest.mark.parametrize("seed", range(64))
@pytest.mark.parametrize("mode", range(24))
def test_usage_errors_never_reflect_values(seed, mode, monkeypatch, capsys):
    token = f"credential-sentinel-{seed:04x}-é\x1b[31m"
    def no_open(*args, **kwargs):
        pytest.fail("invalid arguments must fail before any input is opened")
    monkeypatch.setattr("ifsdoctor.cli.os.open", no_open)
    with pytest.raises(SystemExit) as error:
        main(_usage_case(mode, token))
    assert error.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "credential-sentinel" not in captured.err
    assert "not-opened.build" not in captured.err
    assert "error:" in captured.err
    assert "\x1b" not in captured.err
    if mode == 0:
        assert main(["explain", token]) == 2
        explanation = capsys.readouterr()
        assert "credential-sentinel" not in explanation.err
        assert "unknown code" in explanation.err


def _amplified_source(width, scenario):
    target = "/" + "t" * width
    if scenario == "unknown":
        return f"[unknownA unknownB unknownC] {target}={{\nx\n}}"
    if scenario == "invalid":
        return f"[uid=65536 gid=65536 perms=bad] {target}={{\nx\n}}"
    if scenario == "script":
        return f"[+script] {target}={{\nmissing-a\nmissing-b\nmissing-c\n}}"
    return "\n".join(f"{target}={{\nx\n}}" for _ in range(4))


@pytest.mark.parametrize("width", range(1, 129))
@pytest.mark.parametrize("scenario", ["unknown", "invalid", "script", "duplicate"])
@pytest.mark.parametrize("boundary", ["exact", "short", "count-exact", "count-short"])
def test_diagnostic_budgets_match_exact_message_and_count_boundaries(width, scenario, boundary, monkeypatch):
    source = _amplified_source(width, scenario)
    expected = analyze(parse_buildfile(source))
    # Findings are generated in emission order and sorted only afterwards;
    # aggregate length and count are independent of that ordering.
    chars = sum(len(f.message) for f in expected.findings)
    count = len(expected.findings)
    monkeypatch.setattr(RULES, "MAX_DIAGNOSTIC_CHARS", chars - (boundary == "short"))
    monkeypatch.setattr(RULES, "MAX_DIAGNOSTICS", count - (boundary == "count-short"))
    if boundary in {"short", "count-short"}:
        with pytest.raises(ValueError, match="diagnostic .*limit exceeded"):
            analyze(parse_buildfile(source))
    else:
        actual = analyze(parse_buildfile(source))
        assert actual.findings == expected.findings
        assert len(actual.findings) == count
        assert sum(len(f.message) for f in actual.findings) == chars


def _oracle_case(seed, mode):
    target = f"/image/{seed}"
    env = {"T": target, "VALUE": f"payload-{seed}"}
    inline = "={\nx\n}"
    sources = [
        (target + inline, set()),
        (f"[uid={seed}] " + target + inline, set()),
        (f"[uid={65536+seed}] " + target + inline, {"E010"}),
        ("[perms=04755 uid=0] " + target + inline, {"W011"}),
        ("[perms=0777] " + target + inline, {"W012"}),
        (f"[unknown{seed}=x] " + target + inline, {"W001"}),
        (target + inline + "\n" + target + inline, {"E003"}),
        (target + inline + "\n[+dupignore] " + target + inline, set()),
        ("[type=link] " + target + "=/absent", {"W013"}),
        (target + inline + "\n[type=link] /link=" + target, set()),
        ("[+optional] " + target + "=unique-absent-" + str(seed), {"I002"}),
        (target + "=unique-absent-" + str(seed), {"E001"}),
        ("[uid=0]\n[?uid=65536] " + target + inline, {"E010"}),
        ("[?uid=65536]\n[uid=0] " + target + inline, {"E010"}),
        ("${T}" + inline, set()),
        (f"[+script] {target}={{\nA=one display_msg \"{seed}\"\n}}", set()),
    ]
    return (*sources[mode], env)


@pytest.mark.parametrize("seed", range(80))
@pytest.mark.parametrize("mode", range(16))
def test_config_buildfile_oracles_and_render_metamorphisms(seed, mode, tmp_path, monkeypatch):
    source, expected, env = _oracle_case(seed, mode)
    # Physical newline normalization must preserve entry locations and meaning.
    result = analyze(parse_buildfile(source, env=env), env=env, cwd=str(tmp_path))
    assert {f.code for f in result.findings} - {"E004", "W007"} == expected
    original = render_json(result)
    for newline in ["\r\n", "\r"]:
        changed = analyze(parse_buildfile(source.replace("\n", newline), env=env), env=env, cwd=str(tmp_path))
        assert render_json(changed) == original
    assert render_json(analyze(result.parsed, env=env, cwd=str(tmp_path))) == original
    assert json.loads(render_sarif(result))["version"] == "2.1.0"
    assert "ifsdoctor report" in render_text(result, show_files=True)
    delta = json.loads(render_diff_json(compare_analyses(result, result)))
    assert not delta["added"] and not delta["removed"] and not delta["size_changed"] and not delta["findings_added"] and not delta["findings_resolved"]

    # Fresh deterministic mutation corpus: 1,280 distinct seeds, with grammar
    # delimiters, escapes, controls and variable markers inserted/deleted.
    # Bounds are deliberately small; only a documented syntax rejection is
    # accepted. Unexpected analyzer/renderer exceptions fail this test.
    rng = random.Random(seed * 16 + mode)
    mutated = source
    alphabet = '[]{}="\\$?#:+- \t\n\r\x00\x1bα中'
    for _ in range(rng.randint(1, 8)):
        position = rng.randrange(len(mutated) + 1)
        char = rng.choice(alphabet)
        operation = rng.randrange(3)
        if operation == 0:
            mutated = mutated[:position] + char + mutated[position:]
        elif operation == 1:
            mutated = mutated[:position] + char + mutated[position+1:]
        else:
            mutated = mutated[:position] + mutated[position+1:]
    try:
        parsed = parse_buildfile(mutated, env=env)
    except BuildfileSyntaxError as error:
        assert error.line >= 1
    else:
        # Mutations may turn inline syntax into an absolute host path (even
        # "/"). Keep fuzzing hermetic: all host lookups are unresolved. Real
        # directory I/O and its errors are covered by dedicated fixture tests.
        with monkeypatch.context() as fuzz_patch:
            fuzz_patch.setattr("os.path.exists", lambda path: False)
            fuzzed = analyze(parsed, env=env, cwd=str(tmp_path))
            first_report = render_json(fuzzed)
            assert render_json(analyze(parsed, env=env, cwd=str(tmp_path))) == first_report
            assert len(json.loads(first_report)["files"]) == len(fuzzed.flat)
            json.loads(render_sarif(fuzzed))
            render_text(fuzzed, show_files=True).encode("utf-8", errors="strict")


@pytest.mark.parametrize("width", range(1, 21))
@pytest.mark.parametrize("kind", ["search-count", "search-length", "root-count", "root-length", "cwd", "drop-count", "drop-length", "processor"])
def test_hostile_config_is_rejected_with_stable_nonreflecting_reason(width, kind, tmp_path, monkeypatch):
    module = importlib.import_module("ifsdoctor.analyze")
    token = "private-sentinel-" + "s" * width
    kwargs = {"cwd": str(tmp_path)}
    source = "/target=missing"
    if kind == "search-count":
        monkeypatch.setattr(module, "MAX_SEARCH_PATHS", width)
        kwargs["env"] = {"MKIFS_PATH": ":".join([token] * (width + 1))}
    elif kind == "search-length":
        # Only change the parsed search path limit, keeping cwd valid.
        source = f"[search={token * 300}] /target=missing"
    elif kind == "root-count":
        monkeypatch.setattr(module, "MAX_SEARCH_PATHS", width)
        kwargs["roots"] = [token] * (width + 1)
    elif kind == "root-length":
        kwargs["roots"] = [token * 300]
    elif kind == "cwd":
        kwargs["cwd"] = "/" + token * 300
    elif kind == "drop-count":
        monkeypatch.setattr(module, "MAX_DROP_PATTERNS", width)
        source = f"[drop={','.join([token] * (width+1))}] /target={tmp_path}"
    elif kind == "drop-length":
        source = f"[drop={token * 20}] /target={tmp_path}"
    else:
        kwargs["processor"] = "../" + token
    with pytest.raises(ValueError) as error:
        analyze(parse_buildfile(source), **kwargs)
    assert token not in str(error.value)
    assert "limit exceeded" in str(error.value) or "invalid processor" in str(error.value)


def test_build_metadata_policy():
    metadata = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert metadata["build-system"] == {"requires": BACKENDS, "build-backend": "setuptools.build_meta"}
    assert metadata["project"]["requires-python"] == ">=3.9"
    assert metadata["project"]["dependencies"] == []
    assert "dynamic" not in metadata["project"]
    assert "backend-path" not in metadata["build-system"]
    assert not (ROOT / "setup.py").exists() and not (ROOT / "setup.cfg").exists()


def test_build_lock_matches_registry_artifact_hashes():
    # These two wheel digests are recorded from the official versioned PyPI JSON.
    text = (ROOT / "requirements-build.txt").read_text()
    assert "--only-binary=:all:" in text
    for version, digest in [
        ("78.1.1", "c3a9c4211ff4c309edb8b8c4f1cbfa7ae324c4ba9f91ff254e3d305b9fd54561"),
        ("84.1.0", "5231689c6ac8156cd155cfb98c3fd6fb252c3e7e9bd3d78b64d3c55f132624c9"),
    ]:
        assert f"setuptools=={version}" in text
        assert f"--hash=sha256:{digest}" in text
    assert len(re.findall(r"--hash=sha256:[0-9a-f]{64}", text)) == 2


def test_buildfile_hook_attributes_are_inert(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("analyzer must not execute or fetch buildfile hook data")
    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr("os.system", forbidden)
    marker = tmp_path / "executed"
    text = f'[filter="touch {marker}" linker="curl https://example.invalid/x" module="$(id)"] /x={{\nx\n}}'
    result = analyze(parse_buildfile(text), cwd=str(tmp_path))
    assert len(result.flat) == 1
    assert not marker.exists()


def test_production_diagnostic_budget_stops_small_input_amplification():
    source = "[" + " ".join(f"unknown{i}" for i in range(256)) + "] /" + "t" * 65536 + "={\nx\n}"
    assert len(source) < 70000
    with pytest.raises(ValueError, match="diagnostic text limit exceeded"):
        analyze(parse_buildfile(source))
    # One script can exceed the production count cap without exceeding any
    # parser/line/text budget; no monkeypatched constant is needed here.
    commands = "[+script] /script={\n" + "absent-command\n" * 20000 + "}"
    with pytest.raises(ValueError, match="diagnostic count limit exceeded"):
        analyze(parse_buildfile(commands))


@pytest.mark.parametrize("command", ["check", "report", "diff"])
def test_cli_diagnostic_limit_is_atomic(command, tmp_path, monkeypatch, capsys):
    buildfile = tmp_path / "private-input.build"
    buildfile.write_text(_amplified_source(64, "script"))
    monkeypatch.setattr(RULES, "MAX_DIAGNOSTIC_CHARS", 1)
    args = [command, str(buildfile)]
    if command == "diff":
        args.append(str(buildfile))
    assert main(args) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "ifsdoctor: diagnostic text limit exceeded\n"


@pytest.mark.parametrize("command", ["check", "report", "diff"])
@pytest.mark.parametrize("override", [False, True])
def test_deleted_working_directory_is_guarded_and_explicit_cwd_still_works(command, override, tmp_path, monkeypatch, capsys):
    source = tmp_path / "private-file.build"
    source.write_text("/x={\nx\n}")
    def missing_cwd():
        raise FileNotFoundError(2, "No such file or directory", "private-cwd-sentinel")
    monkeypatch.setattr("os.getcwd", missing_cwd)
    args = [command, str(source)]
    if command == "diff":
        args.append(str(source))
    if override:
        args += ["--cwd", str(tmp_path)]
    code = main(args)
    captured = capsys.readouterr()
    if override:
        assert code == (0 if command == "diff" else 1)
        assert captured.out and captured.err == ""
    else:
        assert code == 2 and captured.out == ""
        assert captured.err == "ifsdoctor: No such file or directory\n"
    assert "private-cwd-sentinel" not in captured.err


@pytest.mark.parametrize("boundary", ["exact", "short", "count-exact", "count-short"])
def test_directory_cap_notices_share_diagnostic_budgets(boundary, tmp_path, monkeypatch):
    module = importlib.import_module("ifsdoctor.analyze")
    monkeypatch.setattr(module, "MAX_DIRECTORY_FILES", 1)
    (tmp_path / "a").write_text("a")
    (tmp_path / "b").write_text("b")
    source = f"/target={tmp_path}"
    expected = analyze(parse_buildfile(source))
    assert any(f.code == "I017" for f in expected.findings)
    chars = sum(len(f.message) for f in expected.findings)
    monkeypatch.setattr(RULES, "MAX_DIAGNOSTIC_CHARS", chars - (boundary == "short"))
    monkeypatch.setattr(RULES, "MAX_DIAGNOSTICS", len(expected.findings) - (boundary == "count-short"))
    if boundary in {"short", "count-short"}:
        with pytest.raises(ValueError, match="diagnostic .*limit exceeded"):
            analyze(parse_buildfile(source))
    else:
        assert analyze(parse_buildfile(source)).findings == expected.findings
