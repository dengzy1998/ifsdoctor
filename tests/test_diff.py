import json

from ifsdoctor.diff import compare_analyses, render_diff_json, render_diff_text


def test_added_removed_and_size_change(lint):
    old = lint('/removed={\na\n}\n/common={\nx\n}')
    new = lint('/added={\nbb\n}\n/common={\nlonger\n}')
    result = compare_analyses(old, new)
    assert result == {
        'added': ['/added'], 'removed': ['/removed'],
        'size_changed': [{'target': '/common', 'old': 2, 'new': 7}],
        'total_old': old.total_bytes, 'total_new': new.total_bytes,
        'findings_added': [], 'findings_resolved': [],
    }
    assert result['total_new'] - result['total_old'] == 6
    assert json.loads(render_diff_json(result)) == result


def test_identical_analyses_have_empty_diff(lint):
    old = lint('missing')
    result = compare_analyses(old, lint('missing'))
    assert all(result[key] == [] for key in
               ('added', 'removed', 'size_changed', 'findings_added', 'findings_resolved'))
    assert result['total_old'] == result['total_new'] == old.total_bytes


def test_findings_added_and_resolved(lint):
    result = compare_analyses(lint('gone'), lint('[+optional] new'))
    assert len(result['findings_added']) == len(result['findings_resolved']) == 1
    added, resolved = result['findings_added'][0], result['findings_resolved'][0]
    assert set(added) == set(resolved) == {'code', 'severity', 'target', 'message'}
    assert (added['code'], added['severity'], added['target']) == ('I002', 'info', '/proc/boot/new')
    assert (resolved['code'], resolved['severity'], resolved['target']) == ('E001', 'error', '/proc/boot/gone')
    assert 'new' in added['message'] and 'gone' in resolved['message']


def test_findings_ignore_line_and_message_changes(lint):
    old = lint('/same=missing-old')
    new = lint('\n# moved\n/same=missing-new')
    assert old.findings[0].line != new.findings[0].line
    assert old.findings[0].message != new.findings[0].message
    result = compare_analyses(old, new)
    assert result['findings_added'] == result['findings_resolved'] == []


def test_finding_code_change_at_same_target(lint):
    result = compare_analyses(lint('missing'), lint('[+optional] missing'))
    assert [f['code'] for f in result['findings_added']] == ['I002']
    assert [f['code'] for f in result['findings_resolved']] == ['E001']


def test_findings_without_targets(lint):
    result = compare_analyses(lint(), lint('', clean=False))
    assert {f['code'] for f in result['findings_added']} == {'E004', 'W007'}
    assert all(f['target'] is None for f in result['findings_added'])
    assert result['findings_resolved'] == []


def test_findings_with_same_identity_reported_once(lint):
    result = compare_analyses(lint(), lint('[+script] /s={\nmissing\nother-missing\n}'))
    assert [f['code'] for f in result['findings_added']] == ['E008']
    assert 'missing' in result['findings_added'][0]['message']


def test_unknown_sizes_and_zero_are_distinct(lint):
    missing = lint('/a=missing')
    empty = lint('/a={\n}')
    assert compare_analyses(missing, empty)['size_changed'] == [{'target': '/a', 'old': None, 'new': 0}]
    assert compare_analyses(empty, missing)['size_changed'] == [{'target': '/a', 'old': 0, 'new': None}]


def test_directory_children_are_compared(lint, tmp_path):
    folder = tmp_path / 'data'
    folder.mkdir()
    (folder / 'old').write_text('old')
    old = lint('/etc=data')
    (folder / 'old').unlink()
    (folder / 'new').write_text('new')
    result = compare_analyses(old, lint('/etc=data'))
    assert result['added'] == ['/etc/new']
    assert result['removed'] == ['/etc/old']
    assert result['size_changed'] == []


def test_duplicate_target_sizes_are_aggregated(lint):
    old = lint('/a={\nx\n}\n/a={\ny\n}')
    new = lint('/a={\nx\n}\n/a={\nyyy\n}')
    result = compare_analyses(old, new)
    assert result['size_changed'] == [{'target': '/a', 'old': 4, 'new': 6}]
    assert result['findings_added'] == result['findings_resolved'] == []


def test_sorted_targets_and_deterministic_output(lint):
    old, new = lint(), lint('/z={\nx\n}\n/a={\nx\n}')
    result = compare_analyses(old, new)
    assert result['added'] == ['/a', '/z']
    assert compare_analyses(old, new) == result
    assert render_diff_json(result) == render_diff_json(result)


def test_text_diff_sections_and_delta(lint):
    result = compare_analyses(lint('/common={\nx\n}\nold'),
                              lint('/common={\nlonger\n}\nnew'))
    text = render_diff_text(result)
    for section in ('Targets added:', 'Targets removed:', 'Target sizes changed:',
                    'Findings added:', 'Findings resolved:'):
        assert section in text
    assert '/common: 2 bytes -> 7 bytes' in text
    assert 'Total size delta: +5 bytes' in text
    assert '/proc/boot/new' in text and '/proc/boot/old' in text
    assert 'Total size delta: -5 bytes' in render_diff_text(compare_analyses(
        lint('/common={\nlonger\n}\nnew'), lint('/common={\nx\n}\nold')))


def test_empty_text_diff(lint):
    text = render_diff_text(compare_analyses(lint(), lint()))
    assert text.count('(none)') == 5
    assert 'Total size delta: +0 bytes' in text


def test_text_unknown_size(lint):
    text = render_diff_text(compare_analyses(lint('/a=missing'), lint('/a={\n}')))
    assert '/a: unknown -> 0 bytes' in text
