"""Fresh adversarial coverage for data-only expansion and terminal rendering."""
import itertools

import pytest

from ifsdoctor.report import _clean_text, render_text
from ifsdoctor.parser import parse_buildfile


_PARSER_METACHARS = '#[]={}"\\$ \t;|()!:'
_BIDI_CONTROLS = tuple(chr(codepoint) for codepoint in (
    0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D,
    0x202E, 0x2066, 0x2067, 0x2068, 0x2069,
))


@pytest.mark.parametrize('left,right', tuple(itertools.product(_PARSER_METACHARS, repeat=2)))
def test_expanded_values_are_not_reparsed_as_buildfile_syntax(left, right):
    value = f'prefix{left}{right}suffix'
    parsed = parse_buildfile('[tag=$HOST] /target=payload', env={'HOST': value})
    assert len(parsed.entries) == 1
    assert parsed.entries[0].attrs['tag'].value == value
    assert parsed.entries[0].host == 'payload'


@pytest.mark.parametrize('control', _BIDI_CONTROLS)
@pytest.mark.parametrize('field', ('source', 'target', 'host', 'finding'))
def test_text_report_neutralizes_bidi_controls(lint, control, field):
    analysis = lint('missing-host')
    if field == 'source':
        analysis.parsed.source_name = f'build{control}.build'
    elif field == 'target':
        analysis.flat[0].entry.target += control
    elif field == 'host':
        analysis.flat[0].host_path = f'/tmp/resolved{control}host'
    else:
        analysis.findings[0].message += control

    output = render_text(analysis, show_files=True)
    assert control not in output
    assert '?' in output


@pytest.mark.parametrize('control', _BIDI_CONTROLS)
def test_text_cleaner_preserves_non_bidi_unicode(control):
    assert _clean_text('name-配置') == 'name-配置'
    assert _clean_text(f'a{control}b') == 'a?b'


@pytest.mark.parametrize('control', _BIDI_CONTROLS)
def test_json_payload_is_not_rewritten_by_terminal_policy(lint, control):
    from ifsdoctor.report import render_json
    analysis = lint('missing-host')
    analysis.parsed.source_name = f'build{control}.build'
    assert control in render_json(analysis)
