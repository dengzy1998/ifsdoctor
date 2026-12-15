import json
import os
import random
import subprocess
import sys

import pytest

from conftest import BOOT, ROOT, SCRIPT
from ifsdoctor.cli import main
from ifsdoctor.report import render_json, render_text
from ifsdoctor.rules import RULE_INFO


@pytest.fixture
def build(tmp_path):
    path = tmp_path / 'test.build'
    path.write_text(BOOT + SCRIPT, encoding='utf-8')
    return path


def test_clean_exit(build, capsys):
    assert main(['check', str(build)]) == 0
    out = capsys.readouterr().out
    assert len(out.splitlines()) == 1 and '0 errors' in out and 'estimated image size' in out


def test_error_exit(build):
    build.write_text(BOOT + SCRIPT + 'absent')
    assert main(['check', str(build)]) == 1


@pytest.mark.parametrize('threshold,exitcode', [('error', 0), ('warning', 1), ('info', 1), ('never', 0)])
def test_warning_threshold(build, threshold, exitcode):
    build.write_text(BOOT)
    assert main(['check', str(build), '--fail-on', threshold]) == exitcode


def test_info_threshold(build):
    build.write_text(BOOT + SCRIPT + '[+optional] absent')
    assert main(['check', str(build), '--fail-on', 'info']) == 1


def test_missing_buildfile(tmp_path, capsys):
    assert main(['check', str(tmp_path / 'absent')]) == 2
    assert 'ifsdoctor:' in capsys.readouterr().err


def test_syntax_exit(build, capsys):
    build.write_text('[virtual=aarch64le] .boot={\nmissing close')
    assert main(['check', str(build)]) == 2
    assert 'line 1' in capsys.readouterr().err


def test_invalid_utf8(build, capsys):
    build.write_bytes(b'\xff')
    assert main(['check', str(build)]) == 2
    assert 'utf-8' in capsys.readouterr().err


@pytest.mark.parametrize('command', ['check', 'report'])
def test_json_schema(build, capsys, command):
    assert main([command, str(build), '--format', 'json']) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(data) == {'tool', 'version', 'buildfile', 'summary', 'findings', 'files'}
    assert data['tool'] == 'ifsdoctor' and data['version'] == '0.1.0'
    assert set(data['summary']) == {'files', 'errors', 'warnings', 'infos', 'image_bytes_est', 'processor'}
    assert set(data['files'][0]) == {'target', 'host', 'kind', 'size', 'est_size', 'line'}
    assert data['files'][0]['host'] is None


def test_finding_schema(build, capsys):
    build.write_text(BOOT + SCRIPT + 'absent')
    assert main(['check', str(build), '--format', 'json']) == 1
    data = json.loads(capsys.readouterr().out)
    assert set(data['findings'][0]) == {'code', 'severity', 'line', 'target', 'message'}


def test_define(build, capsys, monkeypatch):
    monkeypatch.delenv('IFS_TEST_UNDEFINED', raising=False)
    build.write_text(BOOT + SCRIPT + '/data={\nx\n}\n[type=link] /alias=$IFS_TEST_UNDEFINED')
    assert main(['check', str(build), '--define', 'IFS_TEST_UNDEFINED=/data', '--format', 'json']) == 0
    assert json.loads(capsys.readouterr().out)['findings'] == []


def test_define_override(build, capsys, monkeypatch):
    monkeypatch.setenv('IFS_TEST_NAME', 'wrong')
    build.write_text(BOOT + SCRIPT + '/data={\nx\n}\n[type=link] /alias=$IFS_TEST_NAME')
    assert main(['check', str(build), '--define', 'IFS_TEST_NAME=/data']) == 0


@pytest.mark.parametrize('options', [[], ['--bogus'], ['check'], ['check', 'foo', '--define', 'bad'], ['check', 'foo', '--define', '9bad=value'], ['check', 'foo', '--compress-ratio', 'nan'], ['check', 'foo', '--compress-ratio', '-1']])
def test_usage_exit(options):
    with pytest.raises(SystemExit) as exc:
        main(options)
    assert exc.value.code == 2


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(['--version'])
    assert exc.value.code == 0 and capsys.readouterr().out.strip() == '0.1.0'


def test_report_table(build, capsys):
    assert main(['report', str(build)]) == 0
    out = capsys.readouterr().out
    assert 'ifsdoctor report for' in out and 'target\tkind\tsize\test\thost' in out


def test_renderers_deterministic(lint):
    result = lint('missing')
    assert render_json(result) == render_json(result)
    assert 'MISSING' in render_text(result, show_files=True)
    assert 'target\tkind' not in render_text(result, show_files=False)


def test_module_entrypoint(build):
    env = dict(os.environ, PYTHONPATH=str(ROOT / 'src'))
    process = subprocess.run([sys.executable, '-m', 'ifsdoctor', 'check', str(build)], env=env, capture_output=True, text=True)
    assert process.returncode == 0 and '0 errors' in process.stdout and not process.stderr


@pytest.mark.parametrize('command', ['check', 'report'])
@pytest.mark.parametrize('content,exitcode', [
    pytest.param(b'', 1, id='empty'),
    pytest.param(b'# comment\n  # another comment\n', 1, id='comments-only'),
    pytest.param(b'\xff' + random.Random(20261127).randbytes(255), 2, id='invalid-utf8'),
    pytest.param(b'x' * (100 * 1024), 1, id='100kb-line'),
])
def test_cli_robust_inputs(tmp_path, command, content, exitcode):
    path = tmp_path / 'input.build'
    path.write_bytes(content)
    env = dict(os.environ, PYTHONPATH=str(ROOT / 'src'))
    process = subprocess.run(
        [sys.executable, '-m', 'ifsdoctor', command, str(path),
         '--cwd', str(tmp_path), '--format', 'json'],
        env=env, capture_output=True, timeout=15,
    )
    assert process.returncode == exitcode
    assert b'Traceback' not in process.stderr
    if exitcode == 2:
        assert not process.stdout
        assert process.stderr.startswith(b'ifsdoctor:')
        assert b'utf-8' in process.stderr and b'decode' in process.stderr
        assert len(process.stderr.splitlines()) == 1
    else:
        assert not process.stderr
        data = json.loads(process.stdout)
        assert 'E004' in {finding['code'] for finding in data['findings']}
        assert data['summary']['files'] == (1 if content.startswith(b'x') else 0)


def test_json_deterministic_across_processes():
    folder = ROOT / 'examples/qemu-aarch64'
    command = [sys.executable, '-m', 'ifsdoctor', 'report',
               str(folder / 'qemu-aarch64.build'), '--cwd', str(folder), '--format', 'json']
    processes = [subprocess.run(
        command, env=dict(os.environ, PYTHONPATH=str(ROOT / 'src'), PYTHONHASHSEED=seed),
        capture_output=True, timeout=15,
    ) for seed in ('1', '2')]
    assert all(process.returncode == 0 and not process.stderr for process in processes)
    assert processes[0].stdout == processes[1].stdout
    assert json.loads(processes[0].stdout)['summary']['files'] > 0


@pytest.mark.parametrize('code', RULE_INFO)
def test_explain(code, capsys):
    assert main(['explain', code]) == 0
    output = capsys.readouterr()
    assert not output.err
    assert code in output.out
    for value in RULE_INFO[code].values():
        assert value in output.out


@pytest.mark.parametrize('code', ['w001', 'e001', 'i002', 'i017'])
def test_explain_case_insensitive(code, capsys):
    assert main(['explain', code]) == 0
    assert code.upper() in capsys.readouterr().out


@pytest.mark.parametrize('code', ['E999', 'I016', 'unknown'])
def test_explain_unknown(code, capsys):
    assert main(['explain', code]) == 2
    output = capsys.readouterr()
    assert not output.out
    assert code in output.err and 'unknown code' in output.err and 'valid codes:' in output.err
    assert all(valid in output.err for valid in RULE_INFO)


@pytest.mark.parametrize('format', ['text', 'json'])
def test_diff_cli(build, tmp_path, capsys, format):
    new = tmp_path / 'new.build'
    build.write_text(BOOT + SCRIPT + '/common={\nx\n}\nold')
    new.write_text(BOOT + SCRIPT + '/common={\nlonger\n}\nnew')
    assert main(['diff', str(build), str(new), '--format', format, '--fail-on', 'info']) == 0
    output = capsys.readouterr()
    assert not output.err
    if format == 'json':
        data = json.loads(output.out)
        assert set(data) == {'added', 'removed', 'size_changed', 'total_old', 'total_new',
                             'findings_added', 'findings_resolved'}
        assert data['added'] == ['/proc/boot/new'] and data['removed'] == ['/proc/boot/old']
        assert data['size_changed'] == [{'target': '/common', 'old': 2, 'new': 7}]
        assert data['total_new'] - data['total_old'] == 5
        assert data['findings_added'][0]['target'] == '/proc/boot/new'
        assert data['findings_resolved'][0]['target'] == '/proc/boot/old'
    else:
        assert 'Targets added:' in output.out and 'Findings resolved:' in output.out
        assert 'Total size delta: +5 bytes' in output.out


def test_diff_identical_files(build, capsys):
    assert main(['diff', str(build), str(build), '--format', 'json']) == 0
    data = json.loads(capsys.readouterr().out)
    assert data['total_new'] == data['total_old']
    assert all(value == [] for key, value in data.items() if not key.startswith('total_'))


@pytest.mark.parametrize('side', ['old', 'new'])
@pytest.mark.parametrize('problem', ['missing', 'syntax', 'utf8', 'directory'])
def test_diff_input_errors(build, tmp_path, capsys, side, problem):
    bad = tmp_path / 'bad.build'
    if problem == 'syntax':
        bad.write_text('[virtual=aarch64le] .boot={\nunterminated')
    elif problem == 'utf8':
        bad.write_bytes(b'\xff')
    elif problem == 'directory':
        bad.mkdir()
    paths = [str(bad), str(build)] if side == 'old' else [str(build), str(bad)]
    assert main(['diff', *paths]) == 2
    output = capsys.readouterr()
    assert not output.out and 'ifsdoctor:' in output.err


def test_diff_shared_analysis_options(build, tmp_path, capsys, monkeypatch):
    monkeypatch.delenv('QNX_TARGET', raising=False)
    sdk = tmp_path / 'sdk'
    host = sdk / 'x86_64/bin/app'
    host.parent.mkdir(parents=True)
    host.write_bytes(b'x' * 10)
    new = tmp_path / 'new.build'
    build.write_text('[+compress] /common=$IFS_APP\n/old=local')
    new.write_text('/common=$IFS_APP\n/new=local')
    (tmp_path / 'local').write_bytes(b'x')
    assert main(['diff', str(build), str(new), '--root', str(sdk), '--processor', 'x86_64',
                 '--define', 'IFS_APP=wrong', '--define', 'IFS_APP=app', '--compress-ratio', '.2',
                 '--cwd', str(tmp_path), '--format', 'json']) == 0
    data = json.loads(capsys.readouterr().out)
    assert data['size_changed'] == [{'target': '/common', 'old': 2, 'new': 10}]
    assert data['total_old'] == 2 + 1 + 128 * 2
    assert data['total_new'] == 10 + 1 + 128 * 2
    assert data['findings_added'] == data['findings_resolved'] == []


@pytest.mark.parametrize('command', ['check', 'report'])
def test_sarif_cli(build, capsys, command):
    from ifsdoctor import __version__

    build.write_text('[typo] required\n[+optional] optional')
    assert main([command, str(build), '--format', 'json', '--fail-on', 'never']) == 0
    findings = json.loads(capsys.readouterr().out)['findings']
    assert main([command, str(build), '--format', 'sarif']) == 1
    data = json.loads(capsys.readouterr().out)
    assert set(data) == {'version', '$schema', 'runs'}
    assert data['version'] == '2.1.0'
    assert data['$schema'] == 'https://json.schemastore.org/sarif-2.1.0.json'
    assert len(data['runs']) == 1
    run = data['runs'][0]
    driver = run['tool']['driver']
    assert driver['name'] == 'ifsdoctor' and driver['version'] == __version__
    assert {rule['id'] for rule in driver['rules']} == set(RULE_INFO)
    levels = {'error': 'error', 'warning': 'warning', 'info': 'note'}
    for rule in driver['rules']:
        info = RULE_INFO[rule['id']]
        assert rule['shortDescription'] == {'text': info['title']}
        assert rule['fullDescription'] == {'text': info['rationale']}
        assert rule['defaultConfiguration'] == {'level': levels[info['severity']]}
    assert len(run['results']) == len(findings)
    assert {result['level'] for result in run['results']} == {'error', 'warning', 'note'}
    for result, finding in zip(run['results'], findings):
        assert result['ruleId'] == finding['code']
        assert result['level'] == levels[finding['severity']]
        assert result['message'] == {'text': finding['message']}
        location = result['locations'][0]['physicalLocation']
        assert location['artifactLocation']['uri'] == build.as_posix()
        if finding['line'] is None:
            assert 'region' not in location
        else:
            assert location['region'] == {'startLine': finding['line']}


@pytest.mark.parametrize('command', ['check', 'report'])
def test_sarif_clean(build, capsys, command):
    assert main([command, str(build), '--format', 'sarif']) == 0
    assert json.loads(capsys.readouterr().out)['runs'][0]['results'] == []


@pytest.mark.parametrize('threshold,expected', [('error', 0), ('warning', 1), ('info', 1), ('never', 0)])
def test_sarif_threshold(build, capsys, threshold, expected):
    build.write_text(BOOT)
    assert main(['check', str(build), '--format', 'sarif', '--fail-on', threshold]) == expected
    assert json.loads(capsys.readouterr().out)['runs'][0]['results'][0]['ruleId'] == 'W007'
