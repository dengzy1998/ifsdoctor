"""Round 13: artifact URI isolation, hostile grammar, and privacy matrices."""
import json
import random
from urllib.parse import unquote_to_bytes, urlsplit

import pytest

from ifsdoctor.analyze import analyze
from ifsdoctor.cli import main
from ifsdoctor.parser import BuildfileSyntaxError, parse_buildfile
from ifsdoctor.report import render_json, render_sarif, render_text
from ifsdoctor.diff import compare_analyses, render_diff_json


@pytest.mark.parametrize('seed', range(256))
@pytest.mark.parametrize('shape', range(8))
def test_artifact_names_cannot_become_remote_uris(seed, shape):
    source = [f'https:private-{seed}.build', f'file:private-{seed}.build',
              f'//tenant-{seed}/private.build', f'custom{seed}:payload.build',
              f'folder/name {seed}#x?y.build', f'/tmp/配置-{seed}.build',
              f'relative/{seed}%20\\file.build', f'../folder/{seed}:name.build'][shape]
    result = analyze(parse_buildfile('/payload={\nx\n}', source))
    sarif = json.loads(render_sarif(result))
    assert sarif['runs'][0]['results']
    for finding in sarif['runs'][0]['results']:
        uri = finding['locations'][0]['physicalLocation']['artifactLocation']['uri']
        parsed = urlsplit(uri)
        assert not parsed.scheme and not parsed.netloc
        assert not parsed.query and not parsed.fragment
        assert unquote_to_bytes(uri) == source.encode('utf-8')
    assert json.loads(render_json(result))['buildfile'] == source


@pytest.mark.parametrize('seed', range(128))
@pytest.mark.parametrize('scenario', range(16))
def test_hostile_grammar_mutations_are_hermetic_and_deterministic(seed, scenario, monkeypatch, tmp_path):
    target = f'/payload/{seed}-{scenario}'
    sources = [
        f'{target}={{\nx\n}}', f'[uid={seed}] {target}={{\nx\n}}',
        f'[gid={65536+seed}] {target}={{\nx\n}}', f'[+compress] {target}={{\nvalue-{seed}\n}}',
        f'[type=link] {target}=/elsewhere', f'[perms=0777] {target}={{\nx\n}}',
        f'[+script] {target}={{\ndisplay_msg hello-{seed}\n}}', f'[search=local] {target}=missing-{seed}',
        f'[+optional] {target}=missing-{seed}', f'[drop=*.o] {target}=missing-{seed}',
        f'[unknown{seed}=x] {target}={{\nx\n}}', f'[?uid=0] {target}={{\nx\n}}',
        f'${{TARGET}}={{\nvalue-{seed}\n}}', f'{target}={{\nx\n}}\n{target}={{\ny\n}}',
        f'[perms=bad] {target}={{\nx\n}}', f'[type=link] {target}=../outside-{seed}',
    ]
    text = sources[scenario]
    rng = random.Random(130000 + seed * 16 + scenario)
    for _ in range(1 + seed % 5):
        at = rng.randrange(len(text) + 1)
        char = rng.choice('[]{}="\\$#?+-:\n\r\t\x00\x1bα中')
        text = text[:at] + char + text[at + rng.randrange(2):]
    monkeypatch.setattr('os.path.exists', lambda path: False)
    env = {'TARGET': target}
    try:
        parsed = parse_buildfile(text, env=env)
    except BuildfileSyntaxError as error:
        assert error.line >= 1
        assert len(str(error)) < 128
        return
    result = analyze(parsed, env=env, cwd=str(tmp_path))
    encoded = render_json(result)
    assert render_json(analyze(parsed, env=env, cwd=str(tmp_path))) == encoded
    assert len(json.loads(encoded)['files']) == len(result.flat)
    render_text(result, show_files=True).encode('utf-8')
    json.loads(render_sarif(result))
    delta = json.loads(render_diff_json(compare_analyses(result, result)))
    assert not any(delta[k] for k in ['added', 'removed', 'size_changed', 'findings_added', 'findings_resolved'])


@pytest.mark.parametrize('seed', range(128))
@pytest.mark.parametrize('mode', range(16))
def test_cli_secret_arguments_never_enter_diagnostics(seed, mode, capsys, monkeypatch):
    secret = f'credential-{seed:04x}-private-tenant-\x1b[31m'
    command = ['check', 'report', 'diff'][seed % 3]
    argv = [command, 'private-path.build'] + (['private-new.build'] if command == 'diff' else [])
    tails = [
        ['--format='+secret], ['--fail-on='+secret], ['--define='+secret],
        ['--compress-ratio='+secret], ['--unknown='+secret], ['--c='+secret],
        ['--help='+secret], ['--version='+secret], [secret],
        ['--format', secret], ['--fail-on', secret], ['--define', secret],
        ['--compress-ratio', secret], ['--processor='+secret], ['--root='+secret], ['--cwd='+secret],
    ]
    def forbidden_open(*args, **kwargs):
        raise FileNotFoundError(2, 'No such file or directory', secret)
    monkeypatch.setattr('ifsdoctor.cli.os.open', forbidden_open)
    try:
        status = main(argv + tails[mode])
    except SystemExit as error:
        status = error.code
    assert status == 2
    captured = capsys.readouterr()
    assert captured.out == ''
    assert 'credential-' not in captured.err and 'private-path' not in captured.err
    assert '\x1b' not in captured.err


@pytest.mark.parametrize('seed', range(400))
def test_inline_compression_and_duplicate_diff_oracle(seed):
    # Independent byte arithmetic oracle; non-ASCII payloads distinguish bytes
    # from characters and repeated targets exercise aggregate diff sizes.
    payload = 'é中😀' * (1 + seed % 29) + str(seed)
    ratio = [0, .25, .5, 1, 2][seed % 5]
    text = f'[+compress] /p{seed}={{\n{payload}\n}}'
    result = analyze(parse_buildfile(text), compress_ratio=ratio)
    raw = len(result.parsed.entries[0].inline_content.encode('utf-8'))
    import math
    assert result.flat[0].est_size == math.ceil(raw * ratio)
    assert result.total_bytes == math.ceil(raw * ratio) + 128
    doubled = analyze(parse_buildfile(text + '\n' + text), compress_ratio=ratio)
    delta = compare_analyses(result, doubled)
    assert delta['total_new'] == 2 * result.total_bytes
    if result.flat[0].est_size:
        assert delta['size_changed'] == [{'target': f'/p{seed}', 'old': result.flat[0].est_size, 'new': 2 * result.flat[0].est_size}]
    assert not delta['added'] and not delta['removed']
