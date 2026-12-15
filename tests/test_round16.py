"""Round 16 grammar state/escaping models, opaque inline data and CLI privacy.

All grammar fuzz cases stay in parser/link/inline paths: never walk host roots.
"""
import json
from urllib.parse import unquote, urlsplit

import pytest

from ifsdoctor.analyze import analyze
from ifsdoctor.cli import main
from ifsdoctor.parser import BuildfileSyntaxError, parse_buildfile
from ifsdoctor.report import render_json, render_sarif, render_text


def quote(value):
    # Construct buildfile literals from plain data without the parser's helpers.
    return '"' + ''.join('\\' + c if c in '\\"$' else c for c in value) + '"'


@pytest.mark.parametrize('seed', range(4096))
def test_quote_comment_and_continuation_model(seed):
    atoms = [' #comment', '=equals', ']bracket', '"quoted"', '\\backslash',
             '${UNDEFINED}', 'é😀', '[type=script]']
    first = atoms[seed % 8]
    second = atoms[(seed // 8) % 8]
    target = f'/image/{seed}{first}{second}'
    dest = f'../data/{second}{first}{seed}'
    literal = quote(target) + '=' + quote(dest)
    # Insert a continuation at a source-token boundary. Vary physical source
    # location without changing the decoded filespec or attribute values.
    padding = '\n' * (seed // 64 % 8)
    continuation = '\\\n' if seed // 512 % 2 else ''
    text = padding + '[type=link uid=17] ' + continuation + literal + ' # ignored " $NOT_USED\n'
    parsed = parse_buildfile(text, env={'UNDEFINED': 'MUST-NOT-EXPAND'})
    assert len(parsed.entries) == 1
    e = parsed.entries[0]
    assert (e.target, e.link_target, e.kind) == (target, dest, 'link')
    assert e.attrs['uid'].value == '17'
    assert e.line == len(padding) + 1
    assert parsed.variables_used == []


@pytest.mark.parametrize('seed', range(4096))
def test_inline_content_is_opaque_and_escape_model(seed):
    atoms = ['# not a comment', '[uid=0 type=link]', '${TOKEN}', '$(touch /private)',
             'a=b', '"unterminated', '\\}', '\\\\', 'é😀', '\x1b[31m', '  } trailing', 'x\\']
    lines = [f'payload-{seed}', atoms[seed % 12], atoms[(seed // 12) % 12], '${TOKEN}']
    # Independent pair decoder for the only two inline escapes.
    expected = []
    for line in lines:
        out = []; i = 0
        while i < len(line):
            if line[i] == '\\' and i + 1 < len(line) and line[i+1] in '\\}':
                out.append(line[i+1]); i += 2
            else:
                out.append(line[i]); i += 1
        expected.append(''.join(out))
    newline = ['\n', '\r\n', '\r'][seed // 144 % 3]
    text = newline.join([f'/payload{seed}={{', *lines, '}', '[type=link] /tail=/dest'])
    parsed = parse_buildfile(text, env={'TOKEN': 'PRIVATE'})
    assert len(parsed.entries) == 2
    assert parsed.entries[0].inline_content == '\n'.join(expected) + '\n'
    assert parsed.entries[0].kind == 'inline'
    assert parsed.entries[1].link_target == '/dest'
    assert parsed.variables_used == []
    result = analyze(parsed)
    assert result.flat[0].size == len(('\n'.join(expected) + '\n').encode('utf-8'))


@pytest.mark.parametrize('seed', range(4096))
def test_persistent_conditional_attribute_state_machine(seed):
    # The oracle tracks values only, independent of Attribute and parse state.
    state = {'type': 'link'}
    source = ['[type=link]']
    expected = []
    for step in range(6):
        name = ['uid', 'gid', 'optional', 'prefix'][(seed >> (step % 4)) % 4]
        value = f'v{seed}_{step}'
        conditional = bool(seed & (1 << step))
        persistent = bool(seed & (1 << (step + 6)))
        token = ('?' if conditional else '') + name + '=' + value
        current = dict(state)
        if not conditional or name not in current:
            current[name] = value
        if persistent:
            source.append('[' + token + ']'); state = current
        else:
            source.append(f'[{token}] /item{step}=/destination{step}')
            expected.append(current)
    source.append('/last=/destination')
    expected.append(dict(state))
    parsed = parse_buildfile('\n'.join(source))
    assert [{k: a.value for k, a in e.attrs.items()} for e in parsed.entries] == expected
    # A local override may not mutate earlier entries or the next persistent one.
    assert len({id(e.attrs) for e in parsed.entries}) == len(expected)


@pytest.mark.parametrize('seed', range(1024))
def test_malformed_grammar_diagnostics_have_only_category_and_line(seed, tmp_path, capsys):
    secret = f'private-tenant-{seed}-credential'
    padding = '\n' * (seed % 16)
    mode = seed // 16 % 4
    invalid = [f'[uid="{secret}', f'[uid={secret}', f'/{secret}={{\nunterminated', f'/{secret}="unterminated'][mode]
    text = padding + invalid
    with pytest.raises(BuildfileSyntaxError) as exc:
        parse_buildfile(text, source_name=secret)
    assert exc.value.line == len(padding) + 1
    assert secret not in str(exc.value)
    path = tmp_path / (secret + '.build'); path.write_text(text)
    assert main(['report', str(path), '--format=json']) == 2
    output = capsys.readouterr()
    assert not output.out
    assert secret not in output.err
    assert 'line ' + str(len(padding) + 1) in output.err


@pytest.mark.parametrize('seed', range(1142))
def test_artifact_uri_and_terminal_report_data_are_separate(seed):
    atoms = ['https://private.example/', '//private.example/', '../', '%2f',
             '\x1b[31m', '\u202e', '\u2028', 'é😀', '#query?', 'C:\\']
    source = atoms[seed % 10] + f'tenant-{seed}' + atoms[(seed // 10) % 10]
    target = f'/target{seed}\x1b\u202e'
    parsed = parse_buildfile('[type=link] ' + quote(target) + '=/absent', source_name=source)
    result = analyze(parsed)
    structured = json.loads(render_json(result))
    assert structured['buildfile'] == source
    assert structured['files'][0]['target'] == target
    sarif = json.loads(render_sarif(result))
    for finding in sarif['runs'][0]['results']:
        uri = finding['locations'][0]['physicalLocation']['artifactLocation']['uri']
        parts = urlsplit(uri)
        assert not parts.scheme and not parts.netloc
        assert 'tenant-' + str(seed) in unquote(parts.path)
        assert not parts.query and not parts.fragment
    text = render_text(result, show_files=True)
    assert '\x1b' not in text and '\u202e' not in text and '\u2028' not in text
