"""Adversarial expansion of SPEC §§4–8 and the hardening regressions.

Semantic references: SPEC.md; REVIEW-HARDENING-2026-11-27.md; QNX 8.0
mkifs (Buildfiles/perms attributes) and nto_script (Internal commands), at
https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html
https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles/nto_script.html
Tests exercise the documented analyzer subset, including its size heuristic;
they do not claim to build or boot an actual QNX image.

SUSPECTED DEFECTS:
D1: '[virtual="aarch64le\\x1b[31m,raw"] /b={\nstartup\nprocnto\n}'
    (\\x1b denotes an actual ESC). Expected terminal-safe processor header;
    actual render_text emits the ESC from analysis.processor verbatim.
D2: Comparing an empty image with '/evil\\x1b[31m={\nx\n}' (actual ESC)
    emits ESC in render_diff_text's added-target section. Expected terminal-
    safe text, as with the hardened report file table; actual diff is raw.
    Both tests below assert the safe behavior, not the current output.
    Coordinator update: D1 and D2 were confirmed by direct probes and FIXED
    the same day (processor header and all diff text sections now pass
    through the report sanitizer); the two tests run as ordinary tests.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from conftest import BOOT, SCRIPT, codes
from ifsdoctor.analyze import analyze
from ifsdoctor.cli import main
from ifsdoctor.diff import compare_analyses, render_diff_text
from ifsdoctor.parser import BuildfileSyntaxError, parse_buildfile
from ifsdoctor.report import render_sarif, render_text
from ifsdoctor.rules import RULE_INFO

ROOT = Path(__file__).resolve().parents[1]


def inline(target='/a', payload='x\n', attrs=''):
    return (f'[{attrs}] ' if attrs else '') + target + '={\n' + payload + '}\n'


@pytest.mark.parametrize('block', ['[', '[uid="x]"', '[search="[nested]"', '[?+optional'])
def test_unterminated_attribute_opening_line(block):
    with pytest.raises(BuildfileSyntaxError, match='unterminated attribute block') as error:
        parse_buildfile('# before\n\n' + block)
    assert error.value.line == 3


@pytest.mark.parametrize('value', ['[inner]', 'a]b[c', '# [ ]', 'a=b ] c'])
def test_quoted_brackets_are_attribute_content(value):
    entry = parse_buildfile(f'[search="{value}" uid=7] /a=h').entries[0]
    assert entry.attrs['search'].value == value
    assert entry.attrs['uid'].value == '7'
    assert (entry.target, entry.host) == ('/a', 'h')


def test_unquoted_open_bracket_is_not_a_second_attribute_block():
    entry = parse_buildfile('[search=a[b] host').entries[0]
    assert entry.attrs['search'].value == 'a[b'
    assert entry.host == 'host'


@pytest.mark.parametrize('initial,conditional,expected', [
    ('-optional', '?+optional', False), ('+optional', '?-optional', True),
    ('', '?-optional', False), ('', '?+optional', True),
])
def test_conditional_boolean_respects_even_disabled_state(initial, conditional, expected):
    text = (f'[{initial}]\n' if initial else '') + f'[{conditional}] one\ntwo'
    first, second = parse_buildfile(text).entries
    assert first.attrs['optional'].enabled is expected
    assert first.attrs['optional'].conditional is (not bool(initial))
    assert ('optional' in second.attrs) is bool(initial)


@pytest.mark.parametrize('separator', [' ', '\t', ' \t  '])
def test_attribute_whitespace_does_not_split_quoted_value(separator):
    entry = parse_buildfile(f'[uid=0{separator}search="a\tb c"{separator}-raw]\t/a=h').entries[0]
    assert entry.attrs['search'].value == 'a\tb c'
    assert not entry.attrs['raw'].enabled
    assert entry.host == 'h'


@pytest.mark.parametrize('raw,expected,used', [
    ('${A}suffix', 'xsuffix', ['A']), ('$Asuffix', 'long', ['Asuffix']),
    ('${UNDEFINED}/$A', '/x', ['UNDEFINED', 'A']),
    ('$$', '$$', []), (r'\$A/${A}', '$A/x', ['A']),
    ('${A}${A}$A', 'xxx', ['A', 'A', 'A']),
    ('${9BAD}/$9/${A', '${9BAD}/$9/${A', []),
])
def test_variable_token_boundaries(raw, expected, used):
    parsed = parse_buildfile('/image=' + raw, env={'A': 'x', 'Asuffix': 'long'})
    assert parsed.entries[0].host == expected
    assert parsed.variables_used == [(name, 1) for name in used]


@pytest.mark.parametrize('value', ['$B', '${A}', r'\$B', '"quoted"', '[uid=9] # comment'])
def test_environment_values_are_inserted_once_without_reparsing(value):
    parsed = parse_buildfile('[search=$A] /$A=$A', env={'A': value, 'B': 'expanded'})
    entry = parsed.entries[0]
    assert entry.attrs['search'].value == value
    assert entry.target == '/' + value and entry.host == value
    assert parsed.variables_used == [('A', 1)] * 3


def test_undefined_attributes_and_filespecs_have_distinct_first_use_lines(lint):
    result = lint('[search=$MISSING]\n/a=absent-$MISSING/$OTHER\n/b=absent-${OTHER}')
    warnings = [f for f in result.findings if f.code == 'W009']
    assert [(f.line, f.target) for f in warnings] == [(8, None), (9, None)]
    assert '$MISSING' in warnings[0].message and '$OTHER' in warnings[1].message


@pytest.mark.parametrize('text,host', [
    ('/a=host#tail # ignored', 'host#tail'),
    ('[search="dir # literal"] /a=host\t# ignored', 'host'),
    ('/a="host # retained" # ignored', 'host # retained'),
    ('/a=host#', 'host#'),
])
def test_comments_after_attributes_and_equals(text, host):
    assert parse_buildfile(text).entries[0].host == host


@pytest.mark.parametrize('payload,expected', [
    ('', ''), ('{}\n{ nested }\n', '{}\n{ nested }\n'),
    ('\\}\n', '}\n'), ('prefix } suffix\n', 'prefix } suffix\n'),
    ('line\\\nnext\n', 'line\\\nnext\n'),
    ('line\\\\\nnext\n', 'line\\\nnext\n'),
    ('# $A [uid=9]\n', '# $A [uid=9]\n'),
])
def test_inline_payload_boundaries(payload, expected):
    parsed = parse_buildfile(inline(payload=payload) + '/after=host', env={'A': 'changed'})
    assert len(parsed.entries) == 2
    assert parsed.entries[0].inline_content == expected
    assert parsed.entries[1].host == 'host'
    assert parsed.variables_used == []


def test_escaped_closing_brace_does_not_terminate_at_eof():
    with pytest.raises(BuildfileSyntaxError, match='line 2: unterminated inline file'):
        parse_buildfile('\n/a={\n\\}\n')


@pytest.mark.parametrize('prefix,host,target', [
    ('/', 'sub/a', '/sub/a'), ('', 'a', '/a'),
    ('/opt///', 'a', '/opt/a'), ('relative', 'sub/a', 'relative/sub/a'),
    ('/opt', '/absolute', '/absolute'),
])
def test_prefix_join_edges(prefix, host, target):
    parsed = parse_buildfile(f'[prefix="{prefix}"]\n{host}\n/fixed=source')
    assert parsed.entries[0].target == target
    assert parsed.entries[1].target == '/fixed'


def test_search_directive_local_override_then_restore(lint, tmp_path):
    for folder, data in [('persistent', b'abc'), ('local dir', b'x')]:
        (tmp_path / folder).mkdir()
        (tmp_path / folder / 'h').write_bytes(data)
    result = lint('[search=persistent]\n[search="local dir"] /one=h\n/two=h')
    assert [r.size for r in result.flat[-2:]] == [1, 3]
    assert [Path(r.host_path).parent.name for r in result.flat[-2:]] == ['local dir', 'persistent']


@pytest.mark.parametrize('length', [4097, 131072])
def test_long_tokens_do_not_truncate_or_invent_entries(length):
    token = 'a' * length
    parsed = parse_buildfile(f'[search="{token}"] /{token}={token}')
    assert len(parsed.entries) == 1
    entry = parsed.entries[0]
    assert (entry.target, entry.host, entry.attrs['search'].value) == ('/' + token, token, token)


@pytest.mark.parametrize('later,duplicate', [('/a/../b', True), ('/b/', True), ('/B', False)])
def test_duplicate_targets_use_posix_normalization(lint, later, duplicate):
    result = lint(inline('/b') + inline(later))
    assert ('E003' in codes(result)) is duplicate


@pytest.mark.parametrize('attribute', ['uid', 'gid'])
@pytest.mark.parametrize('value,valid', [
    ('00000065535', True), ('00000', True), ('0', True), ('65535', True),
    ('65536', False), ('-0', False), ('+1', False), ('1_000', False),
    ('service-user_2', True), ('_service-name', True), ('2service', False),
    ('daemon.name', False), ('６５５３５', False),
])
def test_id_lexical_and_numeric_boundaries(lint, attribute, value, valid):
    assert ('E010' not in codes(lint(inline(attrs=f'{attribute}={value}')))) is valid


@pytest.mark.parametrize('algorithm,length', [('sha256', 64), ('sha512', 128)])
@pytest.mark.parametrize('delta', [-1, 0, 1])
def test_hash_exact_length(lint, algorithm, length, delta):
    result = lint(inline(attrs=f'{algorithm}=' + 'F' * (length + delta)))
    assert ('E010' in codes(result)) is (delta != 0)


@pytest.mark.parametrize('algorithm,length', [('sha256', 64), ('sha512', 128)])
def test_hash_nonhex_at_valid_length(lint, algorithm, length):
    assert 'E010' in codes(lint(inline(attrs=f'{algorithm}=' + '0' * (length - 1) + 'g')))


@pytest.mark.parametrize('value,valid', [(v, True) for v in ('file', 'link', 'dir', 'fifo', 'sock', 'chr', 'blk')] +
                         [(v, False) for v in ('FILE', 'symlink', '', 'directory')])
def test_type_values_are_case_sensitive(lint, value, valid):
    assert ('E010' not in codes(lint(inline(attrs=f'type={value}')))) is valid


@pytest.mark.parametrize('destination,broken', [
    ('/data/./file', False), ('../data/file', False), ('../../data/file', False),
    ('../data/missing', True), ('/DATA/file', True),
])
def test_link_normalization_and_parent_traversal(lint, destination, broken):
    result = lint(inline('/data/file') + f'[type=link] /links/alias={destination}')
    assert ('W013' in codes(result)) is broken


def test_link_chain_matches_image_entries_without_host_lookup(lint):
    result = lint(inline('/data/file') + '[type=link] /links/one=../data/file\n'
                  '[type=link] /links/two=one\n[type=link] /alias=/links/two')
    assert not ({'W013', 'E001'} & codes(result))
    assert [r.size for r in result.flat[-3:]] == [0, 0, 0]


@pytest.mark.parametrize('size', [0, 1, 17])
@pytest.mark.parametrize('ratio', [0.0, 1.0, 1e308])
def test_compressed_host_and_inline_size_edges(lint, tmp_path, size, ratio):
    (tmp_path / 'host').write_bytes(b'x' * size)
    # Empty inline has no newline; nonempty inline needs its terminating newline.
    payload = '' if size == 0 else 'x' * (size - 1) + '\n'
    result = lint('[+compress] /host=host\n' + inline('/inline', payload, '+compress'),
                  clean=False, compress_ratio=ratio)
    numerator, denominator = ratio.as_integer_ratio()
    expected = (size * numerator + denominator - 1) // denominator
    assert [(r.size, r.est_size) for r in result.flat] == [(size, expected)] * 2
    assert result.total_bytes == 2 * expected + 256


@pytest.mark.parametrize('size,trigger', [(1024 * 1024, False), (1024 * 1024 + 1, True)])
def test_raw_warning_strict_size_boundary(lint, tmp_path, size, trigger):
    with (tmp_path / 'raw').open('wb') as stream:
        stream.truncate(size)
    assert ('W014' in codes(lint('[+raw -compress] /a=raw'))) is trigger


@pytest.mark.parametrize('size,trigger', [(4095, False), (4096, True)])
def test_bootstrap_proxy_exact_byte_boundary(lint, size, trigger):
    base = 'startup\nprocnto\n#'
    payload = base + 'x' * (size - len(base) - 1) + '\n'
    result = lint(inline('/boot', payload, 'virtual=x86_64,raw') + SCRIPT, clean=False)
    assert result.flat[0].size == size
    assert ('W015' in codes(result)) is trigger


def test_directory_cap_not_emitted_at_exact_retained_limit(lint, tmp_path, monkeypatch):
    monkeypatch.setattr('ifsdoctor.analyze.MAX_DIRECTORY_FILES', 2)
    folder = tmp_path / 'd'
    folder.mkdir()
    for name in ['a', 'b', 'ignored.tmp']:
        (folder / name).write_bytes(b'x')
    result = lint('[drop=*.tmp] /d=d')
    assert [e.target for e in result.resolved[-1].entry.children] == ['/d/a', '/d/b']
    assert 'I017' not in codes(result)


def test_present_optional_file_does_not_emit_omission(lint, tmp_path):
    (tmp_path / 'present').touch()
    result = lint('[+optional] /a=present')
    assert not ({'E001', 'I002'} & codes(result))
    assert result.flat[-1].size == 0


@pytest.mark.parametrize('dangling', [False, True])
def test_explicit_host_symlink_and_dangling_symlink(lint, tmp_path, dangling):
    if not dangling:
        (tmp_path / 'real').write_bytes(b'content')
    (tmp_path / 'alias').symlink_to('real')
    result = lint('/a=alias')
    resolved = result.flat[-1]
    assert ('E001' in codes(result)) is dangling
    assert resolved.size == (None if dangling else 7)
    assert resolved.host_path == (None if dangling else str(tmp_path / 'alias'))


def test_missing_absolute_path_reports_only_actual_candidate(lint, tmp_path):
    missing = str(tmp_path / 'absent')
    result = lint(f'/a={missing}', roots=[str(tmp_path / 'sdk')])
    finding = next(f for f in result.findings if f.code == 'E001')
    assert finding.target == '/a'
    assert f'(searched: {missing})' in finding.message
    assert 'sdk' not in finding.message


def test_directory_reanalysis_refreshes_removed_and_added_children(tmp_path):
    folder = tmp_path / 'd'
    folder.mkdir()
    (folder / 'old').write_bytes(b'old')
    parsed = parse_buildfile('/d=d')
    old = analyze(parsed, cwd=str(tmp_path))
    (folder / 'old').unlink()
    (folder / 'new').write_bytes(b'new!')
    new = analyze(parsed, cwd=str(tmp_path))
    assert [r.entry.target for r in old.flat] == ['/d/old']
    assert [r.entry.target for r in new.flat] == ['/d/new']
    assert (old.total_bytes, new.total_bytes) == (131, 132)


@pytest.mark.parametrize('cpu,base', [('aarch64le', 'aarch64'), ('aarch64be', 'aarch64'),
                                     ('x86_64', 'x86_64'), ('leon', 'leon')])
def test_processor_suffix_is_stripped_only_at_end(lint, tmp_path, cpu, base):
    host = tmp_path / 'sdk' / base / 'boot/sys/host'
    host.parent.mkdir(parents=True)
    host.write_bytes(b'cpu')
    result = lint('/a=host', clean=False, processor=cpu,
                  env={'PROCESSOR': 'wrong'}, roots=[str(tmp_path / 'sdk')])
    assert result.flat[0].host_path == str(host)
    assert result.processor == cpu


def test_json_determinism_for_adversarial_input_across_hash_seeds(tmp_path):
    path = tmp_path / 'hash.build'
    path.write_text(BOOT + SCRIPT + inline('/z') + inline('/a') +
                    '[unknown=1 uid=65536] /missing=absent\n[+optional] /optional=absent')
    outputs = []
    for seed in ['0', '17', 'random']:
        process = subprocess.run(
            [sys.executable, '-m', 'ifsdoctor', 'report', str(path), '--cwd', str(tmp_path),
             '--format', 'json', '--fail-on', 'never'],
            env={'PATH': os.defpath, 'PYTHONPATH': str(ROOT / 'src'), 'PYTHONHASHSEED': seed},
            capture_output=True, timeout=15, check=False)
        assert process.returncode == 0 and process.stderr == b''
        outputs.append(process.stdout)
    assert outputs[0] == outputs[1] == outputs[2]
    data = json.loads(outputs[0])
    assert [f['target'] for f in data['files']][-4:] == ['/z', '/a', '/missing', '/optional']
    assert {f['code'] for f in data['findings']} == {'W001', 'E010', 'E001', 'I002'}


@pytest.mark.parametrize('text', ['', '[+optional] /a=missing', '[typo] /a=missing'])
def test_sarif_shape_and_results_match_analysis(lint, text):
    result = lint(text)
    document = json.loads(render_sarif(result))
    assert document['version'] == '2.1.0'
    assert len(document['runs']) == 1
    run = document['runs'][0]
    assert {r['id'] for r in run['tool']['driver']['rules']} == set(RULE_INFO)
    assert len(run['results']) == len(result.findings)
    for row, finding in zip(run['results'], result.findings):
        assert row['ruleId'] == finding.code
        assert row['message'] == {'text': finding.message}
        assert row['locations'][0]['physicalLocation']['region']['startLine'] == finding.line
        assert row['level'] == {'error': 'error', 'warning': 'warning', 'info': 'note'}[finding.severity]


@pytest.mark.parametrize('show_files', [False, True])
def test_text_file_table_distinguishes_empty_missing_inline_and_link(lint, tmp_path, show_files):
    (tmp_path / 'empty').touch()
    result = lint('/empty=empty\n/missing=missing\n' + inline('/inline', '') +
                  '[type=link] /alias=/inline')
    text = render_text(result, show_files=show_files)
    assert ('target\tkind\tsize\test\thost' in text) is show_files
    if show_files:
        assert '/empty\tfile\t0\t0\t' in text
        assert '/missing\tfile\t-\t-\tMISSING' in text
        assert '/inline\tinline\t0\t0\tinline' in text
        assert '/alias\tlink\t0\t0\tlink -> /inline' in text
    assert '[E001]' in text


def test_text_processor_header_sanitizes_escape(lint):
    # SUSPECTED DEFECT D1 above.
    result = lint(inline('/boot', 'startup\nprocnto\n', 'virtual="aarch64le\x1b[31m,raw"'), clean=False)
    assert '\x1b' not in render_text(result, show_files=True)


def test_text_diff_sanitizes_added_target(lint):
    # SUSPECTED DEFECT D2 above.
    comparison = compare_analyses(lint(), lint(inline('/evil\x1b[31m')))
    assert '\x1b' not in render_diff_text(comparison)


def test_diff_identical_duplicate_unknown_sizes(lint):
    text = '/a=missing\n' + inline('/a', '')
    comparison = compare_analyses(lint(text), lint(text))
    for key in ['added', 'removed', 'size_changed', 'findings_added', 'findings_resolved']:
        assert comparison[key] == []
    assert comparison['total_old'] == comparison['total_new']


def test_diff_modified_duplicate_target_aggregates_sizes(lint):
    old = lint(inline('/a', 'x\n') + inline('/a', 'y\n'))
    new = lint(inline('/a', 'x\n') + inline('/a', 'long\n'))
    comparison = compare_analyses(old, new)
    assert comparison['size_changed'] == [{'target': '/a', 'old': 4, 'new': 7}]
    assert comparison['total_new'] - comparison['total_old'] == 3
    assert comparison['findings_added'] == comparison['findings_resolved'] == []


@pytest.mark.parametrize('code', sorted(RULE_INFO))
def test_explain_lowercase_code_includes_exact_registry_contract(code, capsys):
    assert main(['explain', code.lower()]) == 0
    captured = capsys.readouterr()
    info = RULE_INFO[code]
    assert captured.err == ''
    assert captured.out == f"{code} ({info['severity']}): {info['title']}\n{info['rationale']}\n"


@pytest.fixture
def cli_build(tmp_path, monkeypatch):
    # Isolate CLI lookup from the developer's SDK and PATH configuration.
    for name in ['QNX_TARGET', 'MKIFS_PATH', 'PROCESSOR']:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    path = tmp_path / 'input.build'
    path.write_text(BOOT + SCRIPT)
    return path


@pytest.mark.parametrize('command', ['check', 'report'])
@pytest.mark.parametrize('format_name', ['text', 'json', 'sarif'])
@pytest.mark.parametrize('threshold,expected', [('error', 0), ('warning', 0), ('info', 1), ('never', 0)])
def test_cli_info_only_threshold_matrix(cli_build, command, format_name, threshold, expected, capsys):
    cli_build.write_text(BOOT + SCRIPT + '[+optional] /a=absent')
    assert main([command, str(cli_build), '--format', format_name, '--fail-on', threshold]) == expected
    captured = capsys.readouterr()
    assert captured.err == ''
    if format_name == 'json':
        assert [f['code'] for f in json.loads(captured.out)['findings']] == ['I002']
    elif format_name == 'sarif':
        assert [r['level'] for r in json.loads(captured.out)['runs'][0]['results']] == ['note']
    else:
        assert '[I002]' in captured.out and '0 errors, 0 warnings, 1 infos' in captured.out


@pytest.mark.parametrize('command', ['check', 'report'])
@pytest.mark.parametrize('extra,threshold,expected', [
    ('', 'error', 0), ('[unused_typo]', 'error', 0), ('[unused_typo]', 'warning', 1),
    ('/a=absent', 'error', 1), ('/a=absent', 'never', 0),
])
def test_cli_error_and_warning_exit_contract(cli_build, command, extra, threshold, expected, capsys):
    cli_build.write_text(BOOT + SCRIPT + extra)
    assert main([command, str(cli_build), '--fail-on', threshold]) == expected
    captured = capsys.readouterr()
    assert captured.err == '' and 'findings:' in captured.out


@pytest.mark.parametrize('command', ['check', 'report', 'diff'])
@pytest.mark.parametrize('problem', ['missing', 'directory', 'syntax', 'invalid-utf8'])
def test_cli_input_errors_produce_exit_two_without_partial_output(cli_build, tmp_path, command, problem, capsys):
    bad = tmp_path / 'bad.build'
    if problem == 'directory':
        bad.mkdir()
    elif problem == 'syntax':
        bad.write_text('\n[uid="unterminated]')
    elif problem == 'invalid-utf8':
        bad.write_bytes(b'\xff')
    args = [command, str(bad)]
    if command == 'diff':
        args = [command, str(cli_build), str(bad)]
    assert main(args) == 2
    captured = capsys.readouterr()
    assert captured.out == ''
    assert captured.err.startswith('ifsdoctor:') and 'Traceback' not in captured.err
    if problem == 'syntax':
        assert 'line 2' in captured.err


@pytest.mark.parametrize('command', ['check', 'report'])
def test_empty_cli_input_is_valid_syntax_with_structural_errors(cli_build, command, capsys):
    cli_build.write_text('')
    assert main([command, str(cli_build), '--format', 'json']) == 1
    data = json.loads(capsys.readouterr().out)
    assert data['files'] == [] and data['summary']['image_bytes_est'] == 0
    assert {f['code'] for f in data['findings']} == {'E004', 'W007'}


@pytest.mark.parametrize('command', ['check', 'report', 'diff'])
def test_dash_input_is_a_filename_and_does_not_wait_for_stdin(tmp_path, command):
    args = [command, '-'] + (['-'] if command == 'diff' else [])
    process = subprocess.run([sys.executable, '-m', 'ifsdoctor', *args], cwd=tmp_path,
                             env={'PATH': os.defpath, 'PYTHONPATH': str(ROOT / 'src')},
                             input=BOOT + SCRIPT, capture_output=True, text=True, timeout=10)
    assert process.returncode == 2
    assert process.stdout == '' and "'-'" in process.stderr
    assert 'Traceback' not in process.stderr


@pytest.mark.parametrize('format_name', ['text', 'json'])
def test_diff_cli_returns_zero_even_when_both_images_have_errors(cli_build, tmp_path, capsys, format_name):
    cli_build.write_text('/same=absent')
    new = tmp_path / 'new.build'
    new.write_text(inline('/same', ''))
    assert main(['diff', str(cli_build), str(new), '--format', format_name, '--fail-on', 'info']) == 0
    captured = capsys.readouterr()
    assert captured.err == ''
    if format_name == 'json':
        data = json.loads(captured.out)
        assert data['size_changed'] == [{'target': '/same', 'old': None, 'new': 0}]
        assert [f['code'] for f in data['findings_resolved']] == ['E001']
    else:
        assert '/same: unknown -> 0 bytes' in captured.out


@pytest.mark.parametrize('command', ['check', 'report', 'diff'])
def test_unsupported_cli_format_is_usage_error(cli_build, command, capsys):
    args = [command, str(cli_build)] + ([str(cli_build)] if command == 'diff' else [])
    with pytest.raises(SystemExit) as error:
        main(args + ['--format', 'sarif' if command == 'diff' else 'yaml'])
    assert error.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'invalid choice' in captured.err


def test_explain_nonregistered_summary_code_is_exit_two(capsys):
    assert main(['explain', 'I016']) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'unknown code' in captured.err
    assert all(code in captured.err for code in RULE_INFO)
