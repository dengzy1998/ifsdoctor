from pathlib import Path

import pytest

from ifsdoctor.analyze import analyze
from ifsdoctor.parser import parse_buildfile

ROOT = Path(__file__).resolve().parents[1]
BOOT = '[virtual=aarch64le,raw] .boot={\nstartup-test\nPATH=/proc/boot procnto-smp\n}\n'
SCRIPT = '[+script] .script={\necho ready\n}\n'


@pytest.fixture
def lint(tmp_path):
    def run(text="", *, clean=True, env=None, **kwargs):
        text = (BOOT + SCRIPT if clean else "") + text
        env = {} if env is None else env
        return analyze(parse_buildfile(text, env=env), cwd=str(tmp_path), env=env, **kwargs)
    return run


def codes(result):
    return {f.code for f in result.findings}
