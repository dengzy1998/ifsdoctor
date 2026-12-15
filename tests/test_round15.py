"""Round 15 hostile configuration, parser, CLI privacy and build pin corpus."""
import re

import pytest

from ifsdoctor.cli import main
from ifsdoctor.parser import parse_buildfile


@pytest.mark.parametrize('index', range(11118))
def test_round15_adversarial_boundaries(index, capsys):
    mode = index % 4
    seed = index // 4
    if mode == 0:
        payloads = [
            f'quote"{seed}', f'back\\slash{seed}', f'comment #{seed}',
            f'assign=type=script{seed}', f'${{ROUND15}}-{seed}',
            f'line\n[type=script] /injected{seed}', f'配置😀{seed}',
            f'../root-{seed}', f'$(touch /tmp/round15-{seed})',
            f'\x1b[31m{seed}', f'bracket]{seed}', f'brace{{{seed}',
        ]
        value = payloads[seed % len(payloads)]
        parsed = parse_buildfile('[type=link] "/alias"="${VALUE}"', env={'VALUE': value})
        assert len(parsed.entries) == 1
        assert parsed.entries[0].target == '/alias'
        assert parsed.entries[0].link_target == value
    elif mode == 1:
        value = f'\n[type=script] /injected{seed}=x\n# comment\n${{OTHER}}'
        parsed = parse_buildfile('[type=link] "/alias"="${VALUE}"', env={'VALUE': value})
        assert len(parsed.entries) == 1
        assert parsed.entries[0].link_target == value
    elif mode == 2:
        secret = f'/private/tenant-{seed}-credential-\u202e\x1b'
        assert main(['check', secret]) == 2
        error = capsys.readouterr().err
        assert 'ifsdoctor:' in error
        assert f'tenant-{seed}' not in error
        assert '\u202e' not in error and '\x1b' not in error
    else:
        text = open('requirements-build.txt', encoding='utf-8').read()
        pins = re.findall(r'^setuptools==([^ ;\\]+).*?hash=sha256:([0-9a-f]{64})', text, re.M | re.S)
        assert len(pins) == 2
        assert {version for version, _ in pins} == {'78.1.1', '84.1.0'}
        assert all(len(digest) == 64 for _, digest in pins)
