"""Round 9: derived path text budgets and remaining surrogate boundaries."""
import importlib
import json
from pathlib import Path
import pytest
from ifsdoctor.analyze import analyze
from ifsdoctor.parser import BuildfileSyntaxError, parse_buildfile
from ifsdoctor.report import render_json, render_sarif, render_text
from ifsdoctor.diff import compare_analyses, render_diff_json, render_diff_text


@pytest.fixture(scope='module')
def payload(tmp_path_factory):
    directory = tmp_path_factory.mktemp('round9-payload')
    for name in ['a', 'b', 'c']:
        (directory / name).write_text('x')
    return directory


@pytest.mark.parametrize('width', range(64, 364))
@pytest.mark.parametrize('mode', ['exact', 'overflow', 'shared', 'reset'])
def test_directory_path_text_is_charged_before_retaining_child(payload, monkeypatch, width, mode):
    module = importlib.import_module('ifsdoctor.analyze')
    target = '/' + 't' * width
    # Each child retains one target and one absolute host path.
    charge = len(target) + 2 + len(str(payload / 'a'))
    monkeypatch.setattr(module, 'MAX_DIRECTORY_PATH_CHARS', charge * 3 - (mode == 'overflow'))
    parsed = parse_buildfile(f'{target}={payload}' + (f'\n{target}={payload}' if mode == 'shared' else ''))
    if mode in {'overflow', 'shared'}:
        with pytest.raises(ValueError, match='directory path text limit'):
            analyze(parsed)
        assert [len(e.children) for e in parsed.entries] == ([2] if mode == 'overflow' else [3, 0])
    else:
        assert len(analyze(parsed).flat) == 3
        if mode == 'reset':
            assert len(analyze(parsed).flat) == 3


@pytest.mark.parametrize('width', range(32, 160))
@pytest.mark.parametrize('over', [False, True])
def test_implicit_prefix_targets_share_parser_expansion_budget(monkeypatch, width, over):
    module = importlib.import_module('ifsdoctor.parser')
    prefix = '/' + 'p' * width
    # Prefix expansion, then two one-character hosts and their derived targets.
    exact = len(prefix) + 2 * (1 + len(prefix) + 2)
    monkeypatch.setattr(module, 'MAX_EXPANDED_CHARS', exact - over)
    text = f'[prefix={prefix}]\na\nb'
    if over:
        with pytest.raises(ValueError, match='expanded input limit'):
            parse_buildfile(text)
    else:
        parsed = parse_buildfile(text)
        assert [e.target for e in parsed.entries] == [prefix + '/a', prefix + '/b']


@pytest.mark.parametrize('codepoint', range(0xD800, 0xDC00))
def test_high_surrogates_are_safe_in_all_report_formats(codepoint):
    character = chr(codepoint)
    source = 'input' + character + '.build'
    result = analyze(parse_buildfile('[type=link] /target' + character + '=/missing', source))
    text = render_text(result, show_files=True)
    assert character not in text
    text.encode('utf-8', errors='strict')
    assert json.loads(render_json(result))['buildfile'] == source
    render_json(result).encode('utf-8', errors='strict')
    sarif = render_sarif(result)
    sarif.encode('utf-8', errors='strict')
    assert json.loads(sarif)['runs'][0]['results']
    comparison = compare_analyses(analyze(parse_buildfile('')), result)
    assert json.loads(render_diff_json(comparison))['added'] == ['/target' + character]
    render_diff_json(comparison).encode('utf-8', errors='strict')
    assert character not in render_diff_text(comparison)


def test_cli_directory_path_limit_returns_no_partial_output(payload, monkeypatch, tmp_path, capsys):
    from ifsdoctor.cli import main
    module = importlib.import_module('ifsdoctor.analyze')
    monkeypatch.setattr(module, 'MAX_DIRECTORY_PATH_CHARS', 1)
    buildfile = tmp_path / 'input.build'
    buildfile.write_text(f'/image={payload}')
    assert main(['report', str(buildfile)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ''
    assert 'directory path text limit' in captured.err


def test_build_backend_dependency_is_pinned():
    project_file = Path(__file__).resolve().parents[1] / 'pyproject.toml'
    project = project_file.read_text()
    assert "setuptools==78.1.1; python_version < '3.10'" in project
    assert "setuptools==84.1.0; python_version >= '3.10'" in project
    assert 'dependencies = []' in project


@pytest.mark.parametrize(('text', 'line'), [
    ('[uid=0] /target=/host"', 1),
    ('"/target=/host', 1),
    ('[search="unclosed] file', 1),
    ('[uid=0] host=\\\n  "unclosed', 2),
])
def test_unterminated_quotes_are_rejected_at_their_opening_line(text, line):
    with pytest.raises(BuildfileSyntaxError, match='unterminated quoted value') as error:
        parse_buildfile(text)
    assert error.value.line == line
