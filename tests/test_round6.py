"""Round 6: bounded host resolution and shared continuation source maps."""
import importlib
import pytest
from ifsdoctor.analyze import analyze, _search_paths
from ifsdoctor.parser import parse_buildfile, _SourceLineMap
from ifsdoctor.cli import main


@pytest.mark.parametrize('count', range(257, 557))
@pytest.mark.parametrize('origin', ['search', 'MKIFS_PATH'])
def test_excess_search_paths_fail_before_filesystem_probe(count, origin, monkeypatch):
    value = ':'.join(f'p{i}' for i in range(count))
    module = importlib.import_module('ifsdoctor.analyze')
    monkeypatch.setattr(module.os.path, 'exists', lambda p: pytest.fail('unbounded search reached filesystem'))
    parsed = parse_buildfile(f'[search={value}] /target=missing' if origin == 'search' else '/target=missing')
    with pytest.raises(ValueError, match='search path count limit'):
        analyze(parsed, env={'MKIFS_PATH': value} if origin == 'MKIFS_PATH' else {})


@pytest.mark.parametrize('length', range(4097, 4197))
def test_long_search_component_is_rejected(length):
    with pytest.raises(ValueError, match='search path length limit'):
        _search_paths('x' * length)


@pytest.mark.parametrize('offset', range(1, 101))
def test_continuation_slices_share_index_and_keep_source_lines(offset):
    source = _SourceLineMap.from_fragments(['abc'] * 200, range(1, 201))
    view = source[offset:offset + 90][2:72]
    assert list(view) == [(i // 3) + 1 for i in range(offset + 2, offset + 72)]
    assert view._runs is source._runs
    assert view._ends is source._ends


def test_search_boundaries_and_empty_component_semantics():
    assert _search_paths(':'.join([''] * 256)) == [''] * 256
    assert _search_paths('x' * 4096) == ['x' * 4096]


@pytest.mark.parametrize('budget', ['MAX_SEARCH_CANDIDATES', 'MAX_SEARCH_CHARS'])
def test_aggregate_search_budget_rejects_before_next_probe(monkeypatch, budget):
    module = importlib.import_module('ifsdoctor.analyze')
    monkeypatch.setattr(module, budget, 2 if budget.endswith('CANDIDATES') else 1)
    probes = []
    monkeypatch.setattr(module.os.path, 'exists', lambda p: probes.append(p) or False)
    joins = []
    real_join = module.os.path.join
    def counted_join(*parts):
        joins.append(parts)
        return real_join(*parts)
    monkeypatch.setattr(module.os.path, 'join', counted_join)
    text = '/a=missing\n/b=missing\n/c=missing' if budget.endswith('CANDIDATES') else '[search=' + ':'.join(['p'] * 200) + '] /a=missing'
    with pytest.raises(ValueError, match='aggregate search budget'):
        analyze(parse_buildfile(text), cwd='/')
    assert len(probes) == (2 if budget.endswith('CANDIDATES') else 0)
    # Candidate generation itself stops, before constructing the other paths.
    assert len(joins) <= 3


def test_search_order_still_uses_first_existing_payload(tmp_path):
    first = tmp_path / 'first'; first.mkdir()
    second = tmp_path / 'second'; second.mkdir()
    (first / 'payload').write_text('one')
    (second / 'payload').write_text('longer')
    result = analyze(parse_buildfile('[search=first:second] /a=payload'), cwd=str(tmp_path))
    assert result.flat[0].host_path == str(first / 'payload')
    assert result.flat[0].size == 3


@pytest.mark.parametrize('origin', ['root_count', 'root_length', 'candidate_length'])
def test_other_candidate_amplifiers_are_bounded(origin):
    kwargs = {'roots': ['r'] * 257} if origin == 'root_count' else {'roots': ['x' * 4097]} if origin == 'root_length' else {}
    text = '/a=$HOST' if origin == 'candidate_length' else '/a=missing'
    env = {'HOST': 'x' * (4 * 1024 * 1024 + 1)} if origin == 'candidate_length' else {}
    with pytest.raises(ValueError, match='search .* limit'):
        analyze(parse_buildfile(text, env=env), **kwargs)


def test_cli_search_overflow_has_no_partial_report(tmp_path, capsys):
    path = tmp_path / 'input.build'
    path.write_text('[search=' + ':'.join(['p'] * 257) + '] /a=missing')
    assert main(['report', str(path)]) == 2
    output = capsys.readouterr()
    assert output.out == ''
    assert 'search path count limit exceeded' in output.err


def test_many_continued_attributes_keep_variable_locations():
    text = '[' + '\\\n'.join(f'?uid=$V{i} ' for i in range(1000)) + '] /a=missing'
    parsed = parse_buildfile(text)
    assert parsed.variables_used == [(f'V{i}', i + 1) for i in range(1000)]


@pytest.mark.parametrize('token,name', [('$A', 'A'), ('${A}', 'A'), ('$LONG_NAME', 'LONG_NAME'), ('${LONG_NAME}', 'LONG_NAME')])
@pytest.mark.parametrize('defined', [True, False])
def test_repeated_variable_fast_path_preserves_values_and_uses(token, name, defined):
    from ifsdoctor.parser import _expand
    used = []
    env = {name: 'λ$literal'} if defined else {}
    assert _expand(token * 500, 7, env, used) == env.get(name, '') * 500
    assert used == [(name, 7)] * 500
