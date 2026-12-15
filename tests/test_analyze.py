import math
import time
from pathlib import Path

import pytest

from conftest import BOOT, SCRIPT
from ifsdoctor.analyze import analyze
from ifsdoctor.parser import parse_buildfile


def put(path, content='abc'):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


def test_cwd_before_root(lint, tmp_path):
    local = put(tmp_path / 'app')
    put(tmp_path / 'root/aarch64le/sbin/app', 'other')
    result = lint('app', roots=[str(tmp_path / 'root')])
    assert result.flat[-1].host_path == str(local)


@pytest.mark.parametrize('sub', ['aarch64le/sbin', 'aarch64le/usr/sbin', 'aarch64le/boot/sys', 'aarch64/boot/sys', 'aarch64le/bin', 'aarch64le/usr/bin', 'aarch64le/lib', 'aarch64le/lib/dll', 'aarch64le/usr/lib'])
def test_root_layout(lint, tmp_path, sub):
    host = put(tmp_path / 'root' / sub / 'app')
    assert lint('app', roots=[str(tmp_path / 'root')]).flat[-1].host_path == str(host)


def test_root_order(lint, tmp_path):
    first = put(tmp_path / 'r1/aarch64le/usr/lib/app')
    put(tmp_path / 'r2/aarch64le/sbin/app')
    assert lint('app', roots=[str(tmp_path / 'r1'), str(tmp_path / 'r2')]).flat[-1].host_path == str(first)


def test_qnx_target(lint, tmp_path):
    host = put(tmp_path / 'sdk/aarch64le/bin/app')
    assert lint('app', env={'QNX_TARGET': str(tmp_path / 'sdk')}).flat[-1].host_path == str(host)


@pytest.mark.parametrize('cpu,base', [('armle', 'arm'), ('armbe', 'arm'), ('x86_64', 'x86_64')])
def test_processor_resolution(lint, tmp_path, cpu, base):
    host = put(tmp_path / 'sdk' / base / 'boot/sys/app')
    assert lint('app', roots=[str(tmp_path / 'sdk')], processor=cpu).flat[-1].host_path == str(host)


def test_env_processor(lint, tmp_path):
    host = put(tmp_path / 'sdk/x86_64/bin/app')
    assert lint('app', env={'QNX_TARGET': str(tmp_path / 'sdk'), 'PROCESSOR': 'x86_64'}).flat[-1].host_path == str(host)


def test_search_and_mkifs_path(lint, tmp_path):
    first = put(tmp_path / 'search/app')
    put(tmp_path / 'fallback/app')
    result = lint('[search=search] app', env={'MKIFS_PATH': str(tmp_path / 'fallback')})
    assert result.flat[-1].host_path == str(first)
    assert lint('app', env={'MKIFS_PATH': 'fallback'}).flat[-1].host_path == str(tmp_path / 'fallback/app')


def test_relative_path_search(lint, tmp_path):
    host = put(tmp_path / 'search/sub/app')
    assert lint('[search=search] sub/app').flat[-1].host_path == str(host)


def test_absolute_only(lint, tmp_path):
    host = put(tmp_path / 'host')
    assert lint(f'/image={host}').flat[-1].host_path == str(host)
    assert lint(f'/image={tmp_path}/missing').flat[-1].host_path is None


def test_directories(lint, tmp_path):
    put(tmp_path / 'data/z', '123')
    put(tmp_path / 'data/a', '12')
    put(tmp_path / 'data/sub/b', '1234')
    result = lint('/etc=data')
    parent = result.resolved[-1]
    assert parent.entry.kind == 'dir' and parent.size == 9
    assert [e.target for e in parent.entry.children] == ['/etc/a', '/etc/z', '/etc/sub/b']
    assert [r.entry.target for r in result.flat[-3:]] == ['/etc/a', '/etc/z', '/etc/sub/b']
    assert parent not in result.flat  # no double-counting container payload


@pytest.mark.parametrize('drop', ['*.tmp,*.bak', '*.tmp|*.bak'])
def test_drop(lint, tmp_path, drop):
    for name in ['keep', 'discard.tmp', 'discard.bak', 'sub/also.tmp']:
        put(tmp_path / 'data' / name)
    result = lint(f'[drop={drop}] /etc=data')
    assert [c.target for c in result.resolved[-1].entry.children] == ['/etc/keep']


def test_directory_no_symlinks(lint, tmp_path):
    put(tmp_path / 'data/real')
    (tmp_path / 'data/link').symlink_to(tmp_path / 'data/real')
    (tmp_path / 'data/loop').symlink_to(tmp_path / 'data', target_is_directory=True)
    assert len(lint('/etc=data').resolved[-1].entry.children) == 1


def test_empty_directory(lint, tmp_path):
    (tmp_path / 'data').mkdir()
    result = lint('/etc=data')
    assert result.resolved[-1].size == 0 and not result.resolved[-1].entry.children


def test_repeat_analysis(tmp_path):
    put(tmp_path / 'data/a')
    parsed = parse_buildfile(BOOT + SCRIPT + '/etc=data')
    first = analyze(parsed, cwd=str(tmp_path))
    second = analyze(parsed, cwd=str(tmp_path))
    assert len(first.flat) == len(second.flat) == 3


@pytest.mark.parametrize('attr,ratio,expected', [('', .55, 5), ('+compress', .55, 3), ('compress=lzo', .2, 1), ('compress', 0, 0), ('-compress', .55, 5)])
def test_sizes(lint, tmp_path, attr, ratio, expected):
    put(tmp_path / 'host', '12345')
    result = lint((f'[{attr}] ' if attr else '') + 'host', compress_ratio=ratio)
    assert result.flat[-1].size == 5 and result.flat[-1].est_size == expected


def test_utf8_and_overhead(lint):
    result = lint('/a={\né\n}\n[type=link] /b=/a', clean=False)
    assert result.flat[0].size == 3
    assert result.flat[1].size == 0
    assert result.total_bytes == 3 + 128 * 2


def test_missing_sizes(lint):
    r = lint('missing').flat[-1]
    assert r.size is None and r.est_size is None


def test_directory_compression(lint, tmp_path):
    put(tmp_path / 'd/a', '12345')
    put(tmp_path / 'd/b', '12345')
    result = lint('[+compress] /data=d', clean=False)
    assert result.resolved[0].est_size == 6
    assert result.total_bytes == 6 + 2 * 128


def test_processor_summary(lint):
    assert lint().processor == 'aarch64le'
    assert lint('', clean=False).processor is None


@pytest.mark.parametrize('ratio', [-1, math.nan, math.inf])
def test_invalid_ratio(lint, ratio):
    with pytest.raises(ValueError):
        lint(compress_ratio=ratio)


def test_large_buildfile_performance(tmp_path):
    entries = []
    for index in range(5000):
        name = f'file-{index}'
        (tmp_path / name).write_bytes(b'abc')
        entries.append(f'/data/{name}={name}')
    parsed = parse_buildfile('\n'.join(entries))
    started = time.monotonic()
    result = analyze(parsed, cwd=str(tmp_path))
    elapsed = time.monotonic() - started
    assert elapsed < 10, f'5000-file analysis took {elapsed:.2f}s'
    assert len(result.flat) == len(result.resolved) == 5000
    assert all(item.size == item.est_size == 3 for item in result.flat)
    assert result.total_bytes == 5000 * (3 + 128)
