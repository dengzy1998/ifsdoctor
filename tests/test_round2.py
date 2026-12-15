"""Round 2: hostile text/binary input, bounded work, and malformed CPU config."""
import importlib
import json
import os
from pathlib import Path

import pytest

from ifsdoctor.analyze import analyze
from ifsdoctor.cli import main
from ifsdoctor.parser import BuildfileSyntaxError, parse_buildfile
from ifsdoctor.report import render_json
from ifsdoctor.rules import programs

parser_module = importlib.import_module('ifsdoctor.parser')
cli_module = importlib.import_module('ifsdoctor.cli')
analyze_module = importlib.import_module('ifsdoctor.analyze')
MODES = [(cmd, fmt) for cmd in ('check', 'report') for fmt in ('text', 'json', 'sarif')]
MODES += [('diff', 'text'), ('diff', 'json')]


def invoke(path, mode, *options):
    cmd, fmt = mode
    paths = [str(path)] * (2 if cmd == 'diff' else 1)
    return main([cmd, *paths, '--format', fmt, *options])


@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize('data', [b'\0', b'IFS\0', b'\0' * 16, b'abc\0def', b'[virtual=x]\0', b'/a=\0', b'/a={\n\0\n}', b'\xef\xbb\xbf\0'])
def test_binary_images_are_input_errors_without_partial_output(tmp_path, capsys, mode, data):
    path = tmp_path / 'image.ifs'
    path.write_bytes(data)
    assert invoke(path, mode) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert 'binary IFS images are unsupported' in captured.err
    assert 'Traceback' not in captured.err


@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize('data', [b'\xff', b'\xfe', b'\xc0\xaf', b'\xed\xa0\x80', b'\xf4\x90\x80\x80', b'\xe2\x82', b'\x80', b'\xef\xbb'])
def test_invalid_utf8_is_atomic_input_error(tmp_path, capsys, mode, data):
    path = tmp_path / 'hostile.build'
    path.write_bytes(data)
    assert invoke(path, mode) == 2
    captured = capsys.readouterr()
    assert not captured.out and 'Traceback' not in captured.err
    assert 'decode' in captured.err


@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize('extra', [1, 2, 3, 4, 8, 16, 32, 128])
def test_cli_read_is_bounded_before_decoding(tmp_path, capsys, monkeypatch, mode, extra):
    monkeypatch.setattr(cli_module, 'MAX_INPUT_CHARS', 64)
    path = tmp_path / 'huge.build'
    path.write_bytes(b'x' * (64 + extra))
    assert invoke(path, mode) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert 'input limit exceeded' in captured.err


@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize('cpu', ['../secret', '/tmp/cpu', 'a/b', 'a\\b', '.', '..', 'a' * 65, 'a\x1b[31m'])
def test_cpu_config_cannot_escape_root_or_inject_diagnostics(tmp_path, capsys, mode, cpu):
    path = tmp_path / 'empty.build'
    path.write_text('')
    assert invoke(path, mode, '--processor', cpu) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert 'invalid processor' in captured.err
    assert '\x1b' not in captured.err


@pytest.mark.parametrize('syntax', ['$A', '${A}'])
@pytest.mark.parametrize('location', ['target', 'host', 'attribute'])
@pytest.mark.parametrize('size', [17, 31, 32, 33, 64, 127, 128, 129])
def test_expansion_budget_precedes_materialization(monkeypatch, syntax, location, size):
    monkeypatch.setattr(parser_module, 'MAX_EXPANDED_CHARS', 16)
    text = {'target': f'{syntax}=missing', 'host': f'/a={syntax}', 'attribute': f'[search={syntax}] /a=h'}[location]
    with pytest.raises(BuildfileSyntaxError, match='expanded input limit'):
        parse_buildfile(text, env={'A': 'x' * size})


@pytest.mark.parametrize('count', range(1, 17))
def test_many_continuations_preserve_physical_variable_lines(count):
    text = '/a=' + '\\\n'.join(['$A'] * count)
    parsed = parse_buildfile(text, env={'A': 'x'})
    assert parsed.entries[0].host == 'x' * count
    assert parsed.variables_used == [('A', i + 1) for i in range(count)]


@pytest.mark.parametrize('count', [1, 2, 8, 16, 64])
def test_script_assignment_scanning_retains_command(count):
    assert list(programs(' '.join(f'A{i}=x' for i in range(count)) + ' app &')) == ['app']


def test_empty_directory_traversal_has_global_budget(tmp_path, monkeypatch):
    for name in ('a', 'b', 'c'):
        (tmp_path / name).mkdir()
    monkeypatch.setattr(analyze_module, 'MAX_DIRECTORY_NODES', 2)
    with pytest.raises(ValueError, match='directory traversal limit'):
        analyze(parse_buildfile('/image=' + str(tmp_path)), cwd=str(tmp_path))


def test_directory_visit_budget_includes_dropped_files(tmp_path, monkeypatch):
    for i in range(3):
        (tmp_path / f'{i}.tmp').write_text('x')
    monkeypatch.setattr(analyze_module, 'MAX_DIRECTORY_NODES', 2)
    with pytest.raises(ValueError, match='directory traversal limit'):
        analyze(parse_buildfile('[drop=*.tmp] /image=' + str(tmp_path)), cwd=str(tmp_path))


def test_directory_read_error_is_not_silently_empty(tmp_path, monkeypatch):
    def denied(_):
        raise PermissionError('denied')
    monkeypatch.setattr(analyze_module.os, 'scandir', denied)
    with pytest.raises(PermissionError):
        analyze(parse_buildfile('/image=' + str(tmp_path)), cwd=str(tmp_path))


def test_symlink_directory_is_not_followed_when_nested(tmp_path):
    source = tmp_path / 'source'; source.mkdir()
    outside = tmp_path / 'outside'; outside.mkdir()
    (outside / 'private').write_text('secret')
    (source / 'escape').symlink_to(outside, target_is_directory=True)
    result = analyze(parse_buildfile('/image=' + str(source)), cwd=str(tmp_path))
    assert result.flat == []


def test_explicit_host_parent_paths_remain_documented_search_paths(tmp_path):
    work = tmp_path / 'work'; work.mkdir()
    (tmp_path / 'payload').write_text('abc')
    result = analyze(parse_buildfile('/a=../payload'), cwd=str(work))
    assert result.flat[0].size == 3  # --root is a lookup aid, not a sandbox.


@pytest.mark.parametrize('source', ['argument', 'environment'])
@pytest.mark.parametrize('cpu', ['../x', '/x', 'x/y', 'x\\y'])
def test_api_cpu_validation_precedes_filesystem_search(tmp_path, monkeypatch, source, cpu):
    def forbidden(_):
        pytest.fail('filesystem lookup occurred before config validation')
    monkeypatch.setattr(analyze_module.os.path, 'exists', forbidden)
    kwargs = {'processor': cpu} if source == 'argument' else {'env': {'PROCESSOR': cpu}}
    with pytest.raises(ValueError, match='invalid processor'):
        analyze(parse_buildfile('/a=missing'), cwd=str(tmp_path), roots=[str(tmp_path)], **kwargs)


@pytest.mark.parametrize('limit, text, message', [
    ('MAX_INPUT_CHARS', 'x' * 33, 'input limit'),
    ('MAX_ENTRIES', '/a=x\n/b=x\n/c=x', 'entry limit'),
    ('MAX_ATTRIBUTES', '[uid=0 gid=0 perms=755] /a=x', 'attribute limit'),
    ('MAX_EFFECTIVE_ATTRIBUTES', '[uid=0 gid=0]\n/a=x\n/b=x', 'effective attribute limit'),
])
def test_parser_limits_fail_with_source_location(monkeypatch, limit, text, message):
    monkeypatch.setattr(parser_module, limit, 2 if limit != 'MAX_INPUT_CHARS' else 32)
    with pytest.raises(BuildfileSyntaxError, match=message) as exc:
        parse_buildfile(text)
    assert exc.value.line >= 1


@pytest.mark.parametrize('mode', MODES)
def test_fifo_input_is_rejected_before_open(tmp_path, capsys, mode):
    path = tmp_path / 'fifo'
    os.mkfifo(path)
    assert invoke(path, mode) == 2
    captured = capsys.readouterr()
    assert not captured.out and 'regular UTF-8 text file' in captured.err


@pytest.mark.parametrize('mode', MODES)
def test_input_error_diagnostics_sanitize_filename_controls(tmp_path, capsys, mode):
    path = tmp_path / 'missing\x1b[31m\nforged.build'
    assert invoke(path, mode) == 2
    captured = capsys.readouterr()
    assert not captured.out and '\x1b' not in captured.err
    assert len(captured.err.splitlines()) == 1


def test_variable_reference_count_is_bounded_even_for_empty_expansions(monkeypatch):
    monkeypatch.setattr(parser_module, 'MAX_VARIABLE_USES', 2)
    with pytest.raises(BuildfileSyntaxError, match='variable expansion count limit'):
        parse_buildfile('/a=$A$A$A', env={'A': ''})


def test_environment_expansion_budget_is_shared_across_entries(monkeypatch):
    monkeypatch.setattr(parser_module, 'MAX_EXPANDED_CHARS', 32)
    with pytest.raises(BuildfileSyntaxError, match='expanded input limit'):
        parse_buildfile('/a=$A\n/b=$A', env={'A': 'x' * 16})


@pytest.mark.parametrize('count', [1, 2, 8, 16, 64])
def test_script_modifier_scanning_retains_command(count):
    assert list(programs('[+session] ' * count + 'A=x app &')) == ['app']
