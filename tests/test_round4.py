"""Adversarial round 4: terminal integrity, parser fuzzing, and I/O races."""
import os
import tracemalloc
import unicodedata

import pytest

from ifsdoctor import cli as cli_module
from ifsdoctor.cli import main
from ifsdoctor.parser import BuildfileSyntaxError, parse_buildfile
from ifsdoctor.report import _clean_text, render_json, render_text


_FORMAT_CONTROLS = tuple(
    (f"U+{ord(char):04X}", char)
    for char in (
        *(chr(codepoint) for codepoint in range(0x00, 0x20)),
        *(chr(codepoint) for codepoint in range(0x7F, 0xA0)),
        *(chr(codepoint) for codepoint in (
            0x00AD, 0x061C, 0x180E, 0x200B, 0x200E, 0x200F,
            0x2028, 0x2029, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
            0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x2065, 0x2066,
            0x2067, 0x2068, 0x2069, 0xFEFF,
        )),
    )
)


@pytest.mark.parametrize("name,control", _FORMAT_CONTROLS, ids=[name for name, _ in _FORMAT_CONTROLS])
def test_text_sanitizer_replaces_control_and_format_characters(name, control):
    assert _clean_text(f"left{control}right") == "left?right"


def test_text_sanitizer_covers_unicode_control_format_and_line_categories():
    unsafe_categories = {"Cc", "Cf", "Zl", "Zp"}
    for codepoint in range(0x110000):
        character = chr(codepoint)
        if unicodedata.category(character) in unsafe_categories:
            assert _clean_text(f"left{character}right") == "left?right", f"U+{codepoint:04X}"


@pytest.mark.parametrize("name,control", _FORMAT_CONTROLS, ids=[name for name, _ in _FORMAT_CONTROLS])
def test_report_source_name_cannot_add_or_reorder_terminal_text(lint, name, control):
    analysis = lint("missing-host")
    analysis.parsed.source_name = f"report{control}forged"
    output = render_text(analysis, show_files=True)
    assert output.partition("\n")[0] == "ifsdoctor report for report?forged"


@pytest.mark.parametrize("name,control", _FORMAT_CONTROLS, ids=[name for name, _ in _FORMAT_CONTROLS])
def test_argparse_diagnostics_sanitize_unrecognized_arguments(name, control, capsys):
    with pytest.raises(SystemExit) as exc:
        main([f"--unknown{control}"])
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out
    diagnostic = captured.err.split("error: ", 1)[-1].rstrip("\n")
    assert control not in diagnostic


@pytest.mark.parametrize("name,control", _FORMAT_CONTROLS, ids=[name for name, _ in _FORMAT_CONTROLS])
def test_unknown_explain_code_is_safe_for_terminal_output(name, control, capsys):
    assert main(["explain", f"unknown{control}code"]) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert control not in captured.err.rstrip("\n")
    assert "unknown code" in captured.err


@pytest.mark.parametrize("name,control", _FORMAT_CONTROLS, ids=[name for name, _ in _FORMAT_CONTROLS])
def test_structured_json_round_trips_untrusted_control_values(lint, name, control):
    analysis = lint("missing-host")
    analysis.parsed.source_name = f"source{control}name"
    import json

    assert json.loads(render_json(analysis))["buildfile"] == f"source{control}name"


@pytest.mark.parametrize("name,control", _FORMAT_CONTROLS, ids=[name for name, _ in _FORMAT_CONTROLS])
def test_expanded_values_remain_data_in_target_host_and_attribute(name, control):
    target = parse_buildfile("/before$VALUE=payload", env={"VALUE": control})
    host = parse_buildfile("/target=before$VALUE", env={"VALUE": control})
    attribute = parse_buildfile("[search=before$VALUE] /target=payload", env={"VALUE": control})
    assert target.entries[0].target == f"/before{control}"
    assert host.entries[0].host == f"before{control}"
    assert attribute.entries[0].attrs["search"].value == f"before{control}"


def test_opened_descriptor_rejects_path_swapped_to_fifo(tmp_path, monkeypatch, capsys):
    path = tmp_path / "input.build"
    path.write_text("/target=payload")
    real_open = os.open
    swapped = False

    def replace_before_open(filename, flags, *args, **kwargs):
        nonlocal swapped
        if os.fspath(filename) == str(path):
            path.unlink()
            os.mkfifo(path)
            swapped = True
        return real_open(filename, flags, *args, **kwargs)

    monkeypatch.setattr(cli_module.os, "open", replace_before_open)
    assert main(["check", str(path)]) == 2
    captured = capsys.readouterr()
    assert swapped
    assert not captured.out
    assert "regular UTF-8 text file" in captured.err


@pytest.mark.parametrize("text", [
    "/a=x\n/b=y\n/c=z",
    "/a={\nfirst\nsecond\n}\n/b=y",
    "/a=x\\\ncontinued\n/b=y",
])
def test_physical_line_budget_covers_entries_inline_data_and_continuations(monkeypatch, text):
    from ifsdoctor import parser as parser_module

    monkeypatch.setattr(parser_module, "MAX_PHYSICAL_LINES", 2)
    with pytest.raises(BuildfileSyntaxError, match="physical line limit"):
        parse_buildfile(text)


def test_streamed_parser_handles_newline_heavy_input_within_line_budget():
    parsed = parse_buildfile("\n" * 50000)
    assert parsed.entries == []


def test_continuation_source_map_stays_correct_after_many_lines():
    count = 2000
    parsed = parse_buildfile("/target=" + "\\\n".join(["$VALUE"] * count), env={"VALUE": "x"})
    assert parsed.entries[0].host == "x" * count
    assert parsed.variables_used == [("VALUE", line) for line in range(1, count + 1)]


def test_script_command_scan_does_not_materialize_a_token_list():
    from ifsdoctor.rules import programs

    source = "x " * 100_000
    tracemalloc.start()
    try:
        assert list(programs(source)) == ["x"]
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    # The original list-based tokenizer exceeded 9x input size here.
    assert peak < 8 * len(source)


def test_malformed_script_quotes_keep_whitespace_fallback_behavior():
    from ifsdoctor.rules import programs

    assert list(programs("ROOT=/boot app 'unterminated")) == ["app"]
