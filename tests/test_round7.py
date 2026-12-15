"""Round 7: filesystem byte output and directory attribute amplification."""
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import unquote_to_bytes
import pytest
from ifsdoctor.analyze import analyze
from ifsdoctor.parser import parse_buildfile
from ifsdoctor.report import _clean_text, render_json, render_sarif, render_text
from ifsdoctor.diff import compare_analyses, render_diff_json, render_diff_text


@pytest.mark.parametrize('codepoint', range(0xDC00, 0xE000))
def test_isolated_low_surrogate_is_safe_in_every_report(codepoint):
    character = chr(codepoint)
    source = 'source' + character + '.build'
    result = analyze(parse_buildfile('[type=link] /target' + character + '=/missing', source))
    assert _clean_text(source) == 'source?.build'
    text = render_text(result, show_files=True)
    assert character not in text
    text.encode('utf-8', errors='strict')
    structured = render_json(result)
    structured.encode('utf-8', errors='strict')
    assert json.loads(structured)['buildfile'] == source
    sarif = render_sarif(result)
    sarif.encode('utf-8', errors='strict')
    assert json.loads(sarif)['runs'][0]['results']
    comparison = compare_analyses(analyze(parse_buildfile('')), result)
    diff = render_diff_json(comparison)
    diff.encode('utf-8', errors='strict')
    assert json.loads(diff)['added'] == ['/target' + character]
    render_diff_text(comparison).encode('utf-8', errors='strict')


@pytest.mark.parametrize('character', ['\ud800', '\udbff', '\udc80', '\udcff'])
def test_high_surrogates_and_filesystem_escape_edges(character):
    result = analyze(parse_buildfile('/a=missing', 'source' + character))
    assert character not in render_text(result, show_files=False)
    render_json(result).encode('utf-8')
    render_sarif(result).encode('utf-8')


@pytest.mark.parametrize('format', ['text', 'json', 'sarif'])
def test_actual_non_utf8_filename_cli(tmp_path, format):
    name = os.fsencode(tmp_path) + b'/bad-\xff\x9b.build'
    with open(name, 'wb') as stream:
        stream.write(b'/a=missing')
    source = os.fsdecode(name)
    process = subprocess.run([sys.executable, '-m', 'ifsdoctor', 'report', source, '--format', format],
                             capture_output=True, env={**os.environ, 'PYTHONPATH': str(Path(__file__).parents[1] / 'src')})
    assert process.returncode == 1
    assert process.stderr == b''
    output = process.stdout.decode('utf-8', errors='strict')
    if format == 'text':
        assert 'bad-??.build' in output
    elif format == 'json':
        assert json.loads(output)['buildfile'] == source
    else:
        uri = json.loads(output)['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']['uri']
        assert unquote_to_bytes(uri) == name


@pytest.mark.parametrize('attribute_count', range(1, 65))
def test_derived_attribute_budget_fails_before_child_allocation(tmp_path, monkeypatch, attribute_count):
    module = importlib.import_module('ifsdoctor.analyze')
    # One parsed entry plus two retained children fit exactly. The next fails.
    monkeypatch.setattr(module, 'MAX_EFFECTIVE_ATTRIBUTES', attribute_count * 3)
    directory = tmp_path / 'payload'; directory.mkdir()
    for i in range(3):
        (directory / str(i)).write_text('x')
    attrs = ' '.join(f'custom{i}=value' for i in range(attribute_count))
    parsed = parse_buildfile(f'[{attrs}] /image={directory}')
    with pytest.raises(ValueError, match='effective attribute limit'):
        analyze(parsed)
    assert len(parsed.entries[0].children) == 2


def test_directory_attribute_budget_exact_boundary_and_reset(tmp_path, monkeypatch):
    module = importlib.import_module('ifsdoctor.analyze')
    monkeypatch.setattr(module, 'MAX_EFFECTIVE_ATTRIBUTES', 3)
    directory = tmp_path / 'payload'; directory.mkdir()
    for i in range(2):
        (directory / str(i)).write_text('x')
    parsed = parse_buildfile(f'[uid=0] /image={directory}')
    assert len(analyze(parsed).flat) == 2
    assert len(analyze(parsed).flat) == 2


def test_directory_attributes_are_charged_across_entries(tmp_path, monkeypatch):
    module = importlib.import_module('ifsdoctor.analyze')
    monkeypatch.setattr(module, 'MAX_EFFECTIVE_ATTRIBUTES', 3)
    directory = tmp_path / 'payload'; directory.mkdir()
    (directory / 'file').write_text('x')
    parsed = parse_buildfile(f'[uid=0] /a={directory}\n[uid=0] /b={directory}')
    with pytest.raises(ValueError, match='effective attribute limit'):
        analyze(parsed)
    assert [len(e.children) for e in parsed.entries] == [1, 0]


def test_real_directory_attribute_amplification_is_bounded(tmp_path):
    directory = tmp_path / 'payload'; directory.mkdir()
    for i in range(20):
        (directory / str(i)).write_text('x')
    attrs = ' '.join(f'custom{i}=x' for i in range(6000))
    parsed = parse_buildfile(f'[{attrs}] /image={directory}')
    with pytest.raises(ValueError, match='effective attribute limit'):
        analyze(parsed)
    assert len(parsed.entries[0].children) == 15


def test_cli_directory_budget_error_has_no_partial_report(tmp_path, monkeypatch, capsys):
    from ifsdoctor.cli import main
    module = importlib.import_module('ifsdoctor.analyze')
    monkeypatch.setattr(module, 'MAX_EFFECTIVE_ATTRIBUTES', 2)
    directory = tmp_path / 'payload'; directory.mkdir()
    for i in range(2):
        (directory / str(i)).write_text('x')
    buildfile = tmp_path / 'input.build'
    buildfile.write_text(f'[uid=0] /image={directory}')
    assert main(['report', str(buildfile)]) == 2
    output = capsys.readouterr()
    assert output.out == ''
    assert 'effective attribute limit exceeded' in output.err


@pytest.mark.parametrize('format', ['text', 'json'])
def test_cli_diff_with_non_utf8_payload_names(tmp_path, format):
    directory = tmp_path / 'payload'; directory.mkdir()
    name = os.fsencode(directory) + b'/bad-\xff\x9b'
    with open(name, 'wb') as stream:
        stream.write(b'x')
    old = tmp_path / 'old.build'; old.write_text('')
    new = tmp_path / 'new.build'; new.write_text(f'/image={directory}')
    process = subprocess.run([sys.executable, '-m', 'ifsdoctor', 'diff', str(old), str(new), '--format', format],
                             capture_output=True, env={**os.environ, 'PYTHONPATH': str(Path(__file__).parents[1] / 'src')})
    assert process.returncode == 0
    assert process.stderr == b''
    output = process.stdout.decode('utf-8', errors='strict')
    if format == 'json':
        assert json.loads(output)['added'] == ['/image/' + os.fsdecode(b'bad-\xff\x9b')]
    else:
        assert '/image/bad-??' in output
