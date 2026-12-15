"""Deterministic buildfile fuzzing using only the standard library."""
import random

from ifsdoctor.analyze import analyze
from ifsdoctor.model import Analysis, ParsedBuildfile
from ifsdoctor.parser import BuildfileSyntaxError, parse_buildfile


def buildfile_inputs():
    rng = random.Random(20261127)
    tokens = (
        '[', ']', '=', '{', '}', '$', '#', '"', '\\', '\n', '\r', '\r\n',
        ' ', '\t', '+', '-', '?', 'uid', 'gid', 'perms', 'prefix', 'virtual',
        'physical', 'type', 'link', 'search', 'drop', 'script', 'compress',
        'optional', 'frobnicate', 'app', 'files/app', '0755', '0',
        '$NAME', '${ROOT}', '\\$', '\\]', '\\"', '\\\n', '\x00',
    )
    for index in range(1000):
        noise = ''.join(rng.choice(tokens) for _ in range(rng.randrange(150)))
        # Exercise arbitrary syntax and successful attribute/inline parses.
        if index % 4 == 0:
            yield noise
        elif index % 4 == 1:
            yield f'[{noise}] image=files/app\n'
        elif index % 4 == 2:
            yield f'[+script] script={{\n{noise}\n}}\n'
        else:
            yield f'[virtual=aarch64le,raw] boot={{\n{noise}\n}}\n'


def test_seeded_buildfiles_parse_and_analyze(tmp_path):
    parsed_count = syntax_errors = 0
    for index, text in enumerate(buildfile_inputs()):
        try:
            parsed = parse_buildfile(text, source_name=f'fuzz-{index}')
        except BuildfileSyntaxError:
            syntax_errors += 1
            continue
        # Other exceptions propagate and fail the test, including in analysis.
        assert isinstance(parsed, ParsedBuildfile), (index, text)
        result = analyze(parsed, cwd=str(tmp_path), env={})
        assert isinstance(result, Analysis), (index, text)
        parsed_count += 1
    assert parsed_count + syntax_errors == 1000
    assert parsed_count >= 300
    assert syntax_errors > 0
    assert not list(tmp_path.iterdir())
