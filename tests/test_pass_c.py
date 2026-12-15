"""Adversarial contract probes from review Pass C (no QNX SDK required)."""
import json
import os
from pathlib import Path

import pytest

from conftest import BOOT, SCRIPT
from ifsdoctor.analyze import analyze
from ifsdoctor.cli import main
from ifsdoctor.parser import BuildfileSyntaxError, parse_buildfile
from ifsdoctor.report import render_text
from ifsdoctor.rules import RULE_INFO


PROBES = Path(__file__).parent / 'probes' / 'pass_c'


def test_state_machine_probe(tmp_path):
    parsed = parse_buildfile((PROBES / 'state.build').read_text())
    first, second, third, fourth, fifth = parsed.entries
    assert first.attrs['uid'].value == '1'
    assert first.attrs['gid'].value == '2'
    assert first.attrs['script'].enabled
    assert second.attrs['uid'].value == '1'
    assert 'gid' not in second.attrs
    assert not second.attrs['script'].enabled
    assert second.target == '/before/second'
    assert third.target == '/later/third'
    assert third.attrs['gid'].value == '3'
    assert not third.attrs['script'].enabled
    assert fourth.target == '/explicit'
    assert fifth.target == '/later/fifth'
    assert all(e.attrs['uid'].value == '1' for e in parsed.entries)
    assert not any(f.code == 'E008' for f in analyze(parsed, cwd=str(tmp_path)).findings)


def test_inline_probe():
    parsed = parse_buildfile((PROBES / 'inline.build').read_text())
    content, empty, link_typed = parsed.entries
    assert content.inline_content == '[uid=wrong] $UNEXPANDED\n# payload\ntext } tail\\\n'
    assert not parsed.variables_used
    assert empty.kind == 'inline' and empty.inline_content == ''
    assert link_typed.kind == 'inline' and link_typed.host is None
    assert link_typed.inline_content == 'payload\n'


@pytest.mark.parametrize('separator', ['\v', '\f', '\x1c', '\x1d', '\x1e', '\x85', '\u2028', '\u2029'])
def test_inline_only_physical_newlines_close_payload(separator):
    text = '/data={\ncontent' + separator + '}\n[uid=123] still payload\n}\nnext'
    parsed = parse_buildfile(text)
    assert len(parsed.entries) == 2
    assert parsed.entries[0].inline_content == 'content' + separator + '}\n[uid=123] still payload\n'
    assert parsed.entries[1].line == 5
    assert 'uid' not in parsed.entries[1].attrs


def test_non_newline_separator_in_filename():
    parsed = parse_buildfile('a\vb\n$MISSING')
    assert [e.host for e in parsed.entries] == ['a\vb', '']
    assert parsed.variables_used == [('MISSING', 2)]


def test_payload_boundary_probe_cli(tmp_path, capsys):
    path = tmp_path / 'boundary.build'
    payload = 'content\v}\n[uid=123] still payload\n'
    path.write_text(BOOT + SCRIPT + '/data={\n' + payload + '}\n')
    assert main(['report', str(path), '--format', 'json']) == 0
    data = json.loads(capsys.readouterr().out)
    assert data['findings'] == []
    assert data['files'][-1]['target'] == '/data'
    assert data['files'][-1]['size'] == len(payload.encode('utf-8'))


@pytest.mark.parametrize('separator', ['\v', '\f', '\x85', '\u2028'])
def test_programs_do_not_invent_lines(lint, separator):
    text = BOOT.replace('PATH=/proc/boot procnto-smp\n', '')
    text = text.replace('startup-test\n', 'startup-test arg' + separator + 'procnto-smp\n')
    text += '[+script] /script={\necho ready' + separator + 'absent\n}\n'
    result = lint(text, clean=False)
    assert any(f.code == 'E005' for f in result.findings)
    assert not any(f.code == 'E008' for f in result.findings)


@pytest.mark.parametrize('size', [0, 1, 64, 128, 192, 320, 448, 1024, 1536, 123456])
def test_kib_summary_rounding(lint, size):
    result = lint()
    result.total_bytes = size
    assert f'({size / 1024:.1f} KiB)' in render_text(result, show_files=False)


@pytest.mark.parametrize('newline', ['\r\n', '\r', '\n'])
def test_inline_canonical_line_endings(newline):
    parsed = parse_buildfile(newline.join(['/data={', '  payload', '}', 'next']))
    assert parsed.entries[0].inline_content == '  payload\n'
    assert parsed.entries[1].line == 4


def test_filespec_probe():
    entries = parse_buildfile((PROBES / 'filespec.build').read_text()).entries
    assert (entries[0].target, entries[0].host) == ('/target with spaces', 'host=with=equals')
    assert (entries[1].target, entries[1].host) == ('[gid', '0] file')
    assert set(entries[1].attrs) == {'uid'}
    # The contract specifies splitting, but no nonempty-target validator.
    assert (entries[2].target, entries[2].host) == ('', 'missing')
    assert (entries[3].target, entries[3].host) == ('', '')


def test_plain_link_type_still_resolves_host(tmp_path, capsys):
    path = PROBES / 'plain-link.build'
    parsed = parse_buildfile(path.read_text())
    entry = parsed.entries[0]
    assert (entry.kind, entry.host, entry.link_target) == ('file', 'missing', None)
    result = analyze(parsed, cwd=str(tmp_path))
    assert any(f.code == 'E001' for f in result.findings)
    assert main(['check', str(path), '--cwd', str(tmp_path), '--format', 'json']) == 1
    assert 'E001' in {f['code'] for f in json.loads(capsys.readouterr().out)['findings']}


def test_plain_link_type_existing_host(tmp_path):
    (tmp_path / 'host').write_bytes(b'payload')
    result = analyze(parse_buildfile('[type=link] host'), cwd=str(tmp_path))
    assert result.flat[0].size == 7
    assert result.flat[0].entry.kind == 'file'


def test_script_probe(lint):
    result = lint((PROBES / 'scripts.build').read_text())
    errors = [f for f in result.findings if f.code == 'E008']
    assert len(errors) == 3
    assert all(any("'" + name + "'" in f.message for f in errors)
               for name in ('app', 'procnto-helper', '/other/app-long'))
    assert not any(f.code in {'E005', 'W006'} for f in result.findings)


@pytest.mark.parametrize('later', [False, True])
@pytest.mark.parametrize('dupignore', [False, True])
def test_directory_explicit_target_collision(lint, tmp_path, later, dupignore):
    folder = tmp_path / 'data'
    folder.mkdir()
    (folder / 'app').write_text('payload')
    directory, explicit = '/etc=data\n', '/etc/app={\nexplicit\n}\n'
    first, second = (directory, explicit) if later else (explicit, directory)
    result = lint(first + ('[+dupignore] ' if dupignore else '') + second)
    assert any(f.code == 'E003' for f in result.findings) == (not dupignore)


@pytest.mark.parametrize('kind', ['file', 'directory'])
def test_explicit_host_symlink(lint, tmp_path, kind):
    host = tmp_path / 'real'
    if kind == 'directory':
        host.mkdir()
        (host / 'app').write_bytes(b'abc')
    else:
        host.write_bytes(b'abc')
    link = tmp_path / 'alias'
    link.symlink_to(host, target_is_directory=kind == 'directory')
    result = lint('/data=alias')
    assert result.resolved[-1].size == 3
    assert result.resolved[-1].entry.kind == ('dir' if kind == 'directory' else 'file')


def test_search_not_retroactive(lint, tmp_path):
    (tmp_path / 'search').mkdir()
    (tmp_path / 'search' / 'host').write_text('payload')
    result = lint('/first=host\n[search=search]\n/second=host')
    assert result.flat[-2].host_path is None
    assert result.flat[-1].host_path == str(tmp_path / 'search' / 'host')
    assert [f.target for f in result.findings if f.code == 'E001'] == ['/first']


def test_mixed_drop_separators(lint, tmp_path):
    folder = tmp_path / 'data'
    folder.mkdir()
    for name in ('keep', 'a.tmp', 'b.bak', 'c.log'):
        (folder / name).write_text('payload')
    result = lint('[drop="*.tmp|*.bak,*.log"] /data=data')
    assert [e.target for e in result.resolved[-1].entry.children] == ['/data/keep']


@pytest.mark.parametrize('cpu,base', [('x86_64', 'x86_64'), ('aarch64le', 'aarch64')])
def test_qnx_target_processor_base(lint, tmp_path, cpu, base):
    host = tmp_path / 'sdk' / base / 'boot' / 'sys' / 'app'
    host.parent.mkdir(parents=True)
    host.write_text('payload')
    result = lint('app', env={'QNX_TARGET': str(tmp_path / 'sdk'), 'PROCESSOR': cpu})
    assert result.flat[-1].host_path == str(host)


def test_value_validation_probe(lint):
    result = lint((PROBES / 'values.build').read_text())
    assert [f.target for f in result.findings if f.code == 'E010'] == ['/zero', '/hash']
    assert {f.target for f in result.findings if f.code == 'W011'} == {'/setuid-short', '/setuid-long'}


@pytest.mark.parametrize('command', ['check', 'report', 'diff'])
@pytest.mark.parametrize('fmt', ['text', 'json'])
def test_finite_compression_ratio_cannot_overflow(tmp_path, capsys, command, fmt):
    path = tmp_path / 'ratio.build'
    path.write_text(BOOT + SCRIPT + '[+compress] /payload={\n' + 'x' * 4096 + '\n}\n')
    args = [command, str(path)] + ([str(path)] if command == 'diff' else [])
    assert main(args + ['--compress-ratio', '1e308', '--format', fmt]) == 0
    output = capsys.readouterr().out
    if fmt == 'json':
        data = json.loads(output)
        size = data['total_new'] if command == 'diff' else data['summary']['image_bytes_est']
        assert isinstance(size, int) and size > 10 ** 308
    else:
        assert 'bytes' in output


@pytest.mark.parametrize('command', ['check', 'report', 'diff'])
@pytest.mark.parametrize('problem', ['permission', 'directory'])
def test_cli_unreadable_input(tmp_path, capsys, monkeypatch, command, problem):
    path = tmp_path / 'input.build'
    if problem == 'directory':
        path.mkdir()
    else:
        path.write_text(BOOT + SCRIPT)
        path.chmod(0)
        if os.access(path, os.R_OK):
            # An unrestricted root process bypasses mode bits. Still exercise
            # the PermissionError branch on those hosts; this sandbox denies
            # the real read, so the fallback is not used here.
            # NOTE (burn-cron verification 2026-11-28): the CLI reads via
            # os.open (cli.py analyze_file), not Path.open, so patching
            # Path.open never intercepted the read and this test failed
            # (exit 0) in an unrestricted-root shell. Patch os.open instead.
            original_os_open = os.open
            def os_open_patched(p, *args, **kwargs):
                if os.fspath(p) == str(path):
                    raise PermissionError(13, 'Permission denied', str(path))
                return original_os_open(p, *args, **kwargs)
            monkeypatch.setattr(os, 'open', os_open_patched)
    try:
        args = [command, str(path)] + ([str(path)] if command == 'diff' else [])
        assert main(args + ['--fail-on', 'never']) == 2
        output = capsys.readouterr()
        assert output.err.startswith('ifsdoctor:') and not output.out
    finally:
        if problem == 'permission':
            path.chmod(0o600)


@pytest.mark.parametrize('command', ['check', 'report'])
@pytest.mark.parametrize('threshold,expected', [('error', 0), ('warning', 0), ('info', 1), ('never', 0)])
def test_info_only_exit_threshold(tmp_path, capsys, command, threshold, expected):
    path = tmp_path / 'optional.build'
    path.write_text(BOOT + SCRIPT + '[+optional] /data=pass-c-missing-host\n')
    assert main([command, str(path), '--cwd', str(tmp_path), '--fail-on', threshold]) == expected
    assert '[I002]' in capsys.readouterr().out


@pytest.mark.parametrize('name', ['state', 'inline', 'filespec', 'scripts', 'values', 'plain-link'])
def test_probe_cli_json_and_sarif(tmp_path, capsys, name):
    path = PROBES / (name + '.build')
    # Isolate the intentionally empty host in filespec.build from the checkout.
    args = ['report', str(path), '--cwd', str(tmp_path), '--fail-on', 'never']
    assert main(args + ['--format', 'json']) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(data) == {'tool', 'version', 'buildfile', 'summary', 'findings', 'files'}
    assert set(data['summary']) == {'files', 'errors', 'warnings', 'infos', 'image_bytes_est', 'processor'}
    assert all(set(f) == {'code', 'severity', 'line', 'target', 'message'} for f in data['findings'])
    assert all(set(f) == {'target', 'host', 'kind', 'size', 'est_size', 'line'} for f in data['files'])
    assert main(args + ['--format', 'sarif']) == 0
    sarif = json.loads(capsys.readouterr().out)
    run = sarif['runs'][0]
    rules = {rule['id']: rule for rule in run['tool']['driver']['rules']}
    levels = {'error': 'error', 'warning': 'warning', 'info': 'note'}
    assert set(rules) == set(RULE_INFO)
    assert len(run['results']) == len(data['findings'])
    for finding, result in zip(data['findings'], run['results']):
        assert result['ruleId'] == finding['code'] and result['ruleId'] in rules
        assert result['level'] == levels[finding['severity']]
        assert rules[result['ruleId']]['defaultConfiguration']['level'] == result['level']


def test_unterminated_probe_cli(tmp_path, capsys):
    path = PROBES / 'unterminated.build'
    with pytest.raises(BuildfileSyntaxError, match='line 2'):
        parse_buildfile(path.read_text())
    assert main(['check', str(path), '--cwd', str(tmp_path)]) == 2
    assert 'line 2' in capsys.readouterr().err
