import json
import re

import pytest

from conftest import ROOT
from ifsdoctor.analyze import analyze
from ifsdoctor.cli import main
from ifsdoctor.parser import parse_buildfile


@pytest.mark.parametrize('name', ['minimal', 'qemu-aarch64', 'broken'])
def test_example_findings(name):
    folder = ROOT / 'examples' / name
    path = folder / f'{name}.build'
    result = analyze(parse_buildfile(path.read_text(), str(path), env={}), cwd=str(folder), env={})
    expected = set(re.findall(r'`([EWI]\d{3})`', (folder / 'EXPECTED.md').read_text())) if name == 'broken' else set()
    assert {f.code for f in result.findings} == expected
    if name == 'broken':
        assert len(result.findings) == 8


@pytest.mark.parametrize('newline', ['\r\n', '\r'], ids=['crlf', 'cr'])
def test_example_line_endings(newline):
    folder = ROOT / 'examples/qemu-aarch64'
    path = folder / 'qemu-aarch64.build'
    text = path.read_text(encoding='utf-8')
    expected = analyze(parse_buildfile(text, str(path)), cwd=str(folder))
    actual = analyze(parse_buildfile(text.replace('\n', newline), str(path)), cwd=str(folder))
    # Full equality covers targets, findings, inline payloads, and all sizes.
    assert actual == expected


def test_example_utf8_bom():
    folder = ROOT / 'examples/qemu-aarch64'
    path = folder / 'qemu-aarch64.build'
    text = path.read_text(encoding='utf-8')
    expected = analyze(parse_buildfile(text, str(path)), cwd=str(folder))
    actual = analyze(parse_buildfile('\ufeff' + text, str(path)), cwd=str(folder))
    assert not actual.findings
    assert actual == expected


@pytest.mark.parametrize('name,exitcode', [('minimal', 0), ('qemu-aarch64', 0), ('broken', 1)])
@pytest.mark.parametrize('command,fmt', [('check', 'text'), ('report', 'text'), ('check', 'json'), ('report', 'json')])
def test_example_cli(name, exitcode, command, fmt, capsys, monkeypatch):
    monkeypatch.delenv('QNX_STAGE', raising=False)
    folder = ROOT / 'examples' / name
    assert main([command, str(folder / f'{name}.build'), '--cwd', str(folder), '--format', fmt]) == exitcode
    output = capsys.readouterr().out
    if fmt == 'json':
        data = json.loads(output)
        assert bool(data['findings']) == (name == 'broken')
    elif command == 'report':
        assert 'target\tkind\tsize' in output
