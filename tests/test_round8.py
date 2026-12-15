"""Round 8 hostile configuration boundary matrices."""
import pytest

from ifsdoctor.analyze import _drop_patterns, _search_paths


@pytest.mark.parametrize('count', range(257, 917))
@pytest.mark.parametrize('separator', [',', '|'])
def test_drop_pattern_overflow_is_rejected_for_both_separators(count, separator):
    value = separator.join(f'p{i}' for i in range(count))
    with pytest.raises(ValueError, match='drop pattern count limit'):
        _drop_patterns(value)


@pytest.mark.parametrize('length', range(257, 917))
@pytest.mark.parametrize('separator', [':', '|'])
def test_search_component_overflow_stays_bounded(length, separator):
    if separator == '|':
        value = 'x' * length
        with pytest.raises(ValueError, match='drop pattern length limit'):
            _drop_patterns(value)
    else:
        with pytest.raises(ValueError, match='search path length limit'):
            _search_paths('x' * (4096 + length))


@pytest.mark.parametrize('count', range(1, 129))
@pytest.mark.parametrize('separator', [',', '|'])
def test_drop_pattern_parser_preserves_empty_and_literal_patterns(count, separator):
    patterns = _drop_patterns(separator.join(['', 'literal'] * count))
    assert patterns[:2] == ['', 'literal']
    assert len(patterns) == count * 2
