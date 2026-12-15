"""Round 14 independent expansion, permissions, byte arithmetic and privacy oracles."""
import json
import math
import pytest
from ifsdoctor.parser import parse_buildfile
from ifsdoctor.analyze import analyze
from ifsdoctor.cli import main
from ifsdoctor.report import render_json, render_text, render_sarif
from ifsdoctor.diff import compare_analyses


@pytest.mark.parametrize('seed', range(256))
@pytest.mark.parametrize('shape', range(12))
def test_environment_values_remain_data_not_buildfile_syntax(seed, shape):
    payload = [f'quote"{seed}', f'back\\slash{seed}', f'a#comment{seed}',
               f'bracket]{seed}', f'brace{{{seed}', f'equals={seed}',
               f'dollar$OTHER{seed}', f'line\nbreak{seed}', f'配置😀{seed}',
               f'../relative{seed}', f'$(command{seed})', f'\x1b[31m{seed}'][shape]
    # Expansion is one pass: values cannot close quotes or inject attributes,
    # comments, assignments or extra entries. Links avoid all host lookup.
    parsed = parse_buildfile('[type=link uid=7] "/${VALUE}"="${VALUE}"', env={'VALUE':payload})
    assert len(parsed.entries) == 1
    entry = parsed.entries[0]
    assert entry.target == '/' + payload
    assert entry.link_target == payload
    assert entry.attrs['uid'].value == '7'
    result = analyze(parsed)
    assert json.loads(render_json(result))['files'][0]['target'] == '/' + payload
    json.loads(render_sarif(result))
    assert '\x1b' not in render_text(result, show_files=True)


@pytest.mark.parametrize('seed', range(256))
@pytest.mark.parametrize('ratio', [0, .125, .25, .5, .55, 1, 1.5, 2])
def test_payload_estimation_matches_independent_utf8_oracle(seed, ratio):
    payload = ('é中😀\\$#[]=' * (1+seed%17)) + str(seed)
    source = f'[+compress] /payload{seed}={{\n{payload}\n}}'
    result = analyze(parse_buildfile(source), compress_ratio=ratio)
    size = len((payload+'\n').encode('utf-8'))
    assert result.flat[0].size == size
    assert result.total_bytes == math.ceil(size * ratio)+128
    other = analyze(parse_buildfile(source.replace('+compress','-compress')), compress_ratio=ratio)
    delta = compare_analyses(result, other)
    assert delta['total_new'] == size+128
    assert not delta['added'] and not delta['removed']
    assert bool(delta['size_changed']) == (math.ceil(size*ratio) != size)


@pytest.mark.parametrize('seed', range(256))
@pytest.mark.parametrize('mode', range(8))
def test_cli_rejected_config_does_not_reflect_private_values(seed, mode, capsys):
    secret = f'private-tenant-{seed}-credential-\u202e\x1b'
    tails = [['--format='+secret], ['--fail-on='+secret], ['--compress-ratio='+secret],
             ['--define='+secret], ['--unknown='+secret], ['--c='+secret],
             ['--help='+secret], [secret]]
    with pytest.raises(SystemExit) as exc:
        main(['report', 'not-opened.build']+tails[mode])
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert 'private-tenant' not in captured.err
    assert '\x1b' not in captured.err and '\u202e' not in captured.err


@pytest.mark.parametrize('seed', range(256))
@pytest.mark.parametrize('kind', range(6))
def test_attribute_security_boundaries_with_independent_oracles(seed, kind):
    if kind < 2:
        name = ['uid', 'gid'][kind]
        value = [str(seed), str(65535+seed), '0'*seed+str(seed), f'{seed}x'][seed%4]
        valid = value.isascii() and value.isdigit() and int(value) <= 65535
        attrs = f'{name}={value}'
        expected = not valid
    elif kind < 4:
        mode = (seed*37 + (0o4000 if kind == 2 else 0)) % 0o10000
        attrs = f'perms={mode:04o}'
        expected = False
    else:
        length = 64 if kind == 4 else 128
        value = ('a'*length if seed%2 else 'g'*length) if seed%3 else 'a'*(length+seed%7+1)
        attrs = f'sha{256 if kind==4 else 512}={value}'
        expected = len(value)==length and all(c in '0123456789abcdefABCDEF' for c in value)
        expected = not expected
    result = analyze(parse_buildfile(f'[{attrs}] /proc/boot/p{seed}={{\nx\n}}'))
    codes = {f.code for f in result.findings}
    assert ('E010' in codes) == expected
    if kind in (2,3):
        assert ('W011' in codes) == bool(mode & 0o6000)
        assert ('W012' in codes) == bool(mode & 0o002)
