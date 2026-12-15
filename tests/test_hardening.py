"""Regression tests for the 2026-11-27 hardening review (REVIEW-HARDENING-2026-11-27.md)."""
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

from ifsdoctor.parser import _expand, parse_buildfile
from ifsdoctor.report import render_text

from conftest import codes

ROOT = Path(__file__).resolve().parents[1]


# H-01: an even trailing backslash run is escaped literals, not a continuation.
def test_escaped_backslash_pair_is_not_a_continuation():
    entries = parse_buildfile('first\\\\\nsecond\n').entries
    assert [e.target for e in entries] == ['/proc/boot/first\\', '/proc/boot/second']


def test_single_backslash_still_continues():
    entries = parse_buildfile('first\\\nsecond\n').entries
    assert len(entries) == 1


def test_triple_backslash_continues_with_literal():
    # Odd run (3): one continuation + one escaped literal backslash remains.
    entries = parse_buildfile('first\\\\\\\nsecond\n').entries
    assert len(entries) == 1
    assert entries[0].target == '/proc/boot/first\\second'


# H-02: variable expansion must not be quadratic in line length.
def test_expand_scales_linearly():
    text = '$A' * 128_000
    start = time.perf_counter()
    out = _expand(text, 1, {'A': 'x'}, [])
    elapsed = time.perf_counter() - start
    assert out == 'x' * 128_000
    assert elapsed < 2.0  # the slicing version took ~2.7s at this size


# H-03: display_msg and procmgr_symlink are QNX internal script commands.
def test_internal_commands_are_builtins(lint):
    result = lint('[+script] /s={\ndisplay_msg ready\nprocmgr_symlink ../../proc/boot/ldqnx-64.so.2 /usr/lib/ldqnx-64.so.2\n}\n')
    assert 'E008' not in codes(result)


# H-04: mkifs accepts octal, "*" and symbolic perms; uid/gid accept "*".
@pytest.mark.parametrize('spec', ['perms=*', 'perms=+x', 'perms=u=rwx,go=rx', 'perms=a-w', 'dperms=*', 'dperms=u=rwx'])
def test_valid_perms_forms(lint, spec):
    assert 'E010' not in codes(lint(f'[{spec}] /a={{\nx\n}}'))


@pytest.mark.parametrize('spec', ['uid=*', 'gid=*'])
def test_star_ids(lint, spec):
    assert 'E010' not in codes(lint(f'[{spec}] /a={{\nx\n}}'))


@pytest.mark.parametrize('spec', ['perms=0999', 'perms=q+x', 'perms=u=rwz', 'perms=', 'uid=**'])
def test_still_invalid_values(lint, spec):
    assert 'E010' in codes(lint(f'[{spec}] /a={{\nx\n}}'))


def test_symbolic_perms_do_not_crash_privilege_rules(lint):
    # W011/W012 parse the octal value; valid non-octal forms must skip safely.
    result = lint('[perms=u=rwx] /proc/boot/a={\nx\n}')
    assert 'W011' not in codes(result) and 'W012' not in codes(result)


# H-05: closing the consumer pipe early must not produce a traceback.
def test_broken_pipe_has_no_traceback(tmp_path):
    buildfile = tmp_path / 'big.build'
    buildfile.write_text(''.join(f'/proc/boot/f{i}=host{i}\n' for i in range(3000)))
    proc = subprocess.Popen(
        [sys.executable, '-m', 'ifsdoctor', 'report', str(buildfile), '--format', 'json'],
        env={'PYTHONPATH': str(ROOT / 'src'), 'PATH': '/usr/bin:/bin'},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    proc.stdout.read(1)
    proc.stdout.close()  # consumer goes away mid-report: the broken pipe case
    stderr = proc.stderr.read()
    returncode = proc.wait(timeout=60)
    assert returncode in (0, 1)  # 1 = findings-based exit, not a crash
    assert b'Traceback' not in stderr


# H-06: text output sanitizes control characters from untrusted names.
def test_text_report_sanitizes_control_characters(lint):
    result = lint('/x\x1b[31mRED=payload\n')
    result.parsed.source_name = 'evil\x1b[7mname.build'
    text = render_text(result, show_files=True)
    assert '\x1b' not in text
    assert '\x07' not in text
    assert not re.search(r'[\x00-\x08\x0b-\x1f]', text)
