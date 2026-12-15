import pytest

from ifsdoctor.parser import BuildfileSyntaxError, parse_buildfile


def parse(text, **kwargs):
    return parse_buildfile(text, **kwargs)


@pytest.mark.parametrize('text,host', [('foo#bar', 'foo#bar'), ('foo #bar', 'foo'), ('foo\t#bar', 'foo'), ('"foo #bar"', 'foo #bar')])
def test_comments(text, host):
    assert parse(text).entries[0].host == host


def test_empty_comments():
    assert not parse('# comment\n  # comment\n\n').entries


def test_persistence():
    entries = parse('[uid=3]\n[gid=4] a\nb').entries
    assert entries[0].attrs['uid'].value == '3'
    assert entries[0].attrs['gid'].value == '4'
    assert 'gid' not in entries[1].attrs


def test_conditional():
    entries = parse('[uid=1]\n[?uid=2 ?gid=3] a\nb').entries
    assert entries[0].attrs['uid'].value == '1'
    assert entries[0].attrs['gid'].conditional
    assert 'gid' not in entries[1].attrs


def test_conditional_persistent():
    e = parse('[?uid=2]\n[?uid=3]\na').entries[0]
    assert e.attrs['uid'].value == '2'


def test_attribute_forms():
    attrs = parse('[+optional -raw ifs_csa compress=lzo uid=0] a').entries[0].attrs
    assert attrs['optional'].enabled and attrs['optional'].value is None
    assert not attrs['raw'].enabled
    assert attrs['ifs_csa'].value is None
    assert attrs['compress'].value == 'lzo'


def test_quoted_attribute():
    e = parse('[search="one dir:two" virtual="aarch64le, raw"] a').entries[0]
    assert e.attrs['search'].value == 'one dir:two'
    assert e.attrs['virtual'].value == 'aarch64le, raw'


def test_quoted_filenames():
    e = parse('"/path in image"="host file"').entries[0]
    assert (e.target, e.host) == ('/path in image', 'host file')


def test_first_unquoted_equals():
    e = parse('"a=b"="c=d"').entries[0]
    assert (e.target, e.host) == ('a=b', 'c=d')


def test_inline_verbatim():
    e = parse('a={ # open\n  # not a comment\n[uid=1] $FOO\n\\}\n\\\\\n}\n').entries[0]
    assert e.inline_content == '  # not a comment\n[uid=1] $FOO\n}\n\\\n'
    assert e.host is None and e.kind == 'inline'


def test_no_inline_expansion():
    p = parse('a={\n$VAR\n}', env={'VAR': 'replaced'})
    assert p.entries[0].inline_content == '$VAR\n'
    assert p.variables_used == []


@pytest.mark.parametrize('text', ['\na={\nhello', '\n[uid=0'])
def test_syntax_open_line(text):
    with pytest.raises(BuildfileSyntaxError, match='line 2') as exc:
        parse(text)
    assert exc.value.line == 2


def test_variables():
    p = parse('[search=${ROOT}]\n$NAME=${ROOT}/$UNSET', env={'ROOT': '/sdk', 'NAME': 'a'})
    assert p.variables_used == [('ROOT', 1), ('NAME', 2), ('ROOT', 2), ('UNSET', 2)]
    assert p.entries[0].host == '/sdk/'


def test_default_env_empty(monkeypatch):
    monkeypatch.setenv('IFS_TEST_VAR', 'ambient')
    assert parse('$IFS_TEST_VAR').entries[0].host == ''


def test_escapes():
    p = parse(r'[search="x\]y"] "a\"b"=dir\\file\$VAR')
    e = p.entries[0]
    assert e.attrs['search'].value == 'x]y'
    assert (e.target, e.host) == ('a"b', 'dir\\file$VAR')
    assert p.variables_used == []


def test_link():
    e = parse('[type=link] /a=../b').entries[0]
    assert (e.kind, e.host, e.link_target) == ('link', '../b', '../b')


@pytest.mark.parametrize('text,target', [('a', '/proc/boot/a'), ('/a', '/a'), ('[prefix=/opt/]\na', '/opt/a'), ('[prefix=/opt]\nx=y', 'x')])
def test_prefix(text, target):
    assert parse(text).entries[0].target == target


def test_continuation():
    e = parse('[uid=0 \\\ngid=1] foo').entries[0]
    assert e.line == 1 and e.attrs['gid'].value == '1'
    assert e.attrs['gid'].line == 2


def test_continuation_expansion_lines():
    p = parse('  [uid=$USER \\\n    search=$SEARCH] \\\n    $TARGET = \\\n    $HOST', env={'USER': 'root'})
    assert p.variables_used == [('USER', 1), ('SEARCH', 2), ('TARGET', 3), ('HOST', 4)]


def test_second_block_is_filename():
    e = parse('[uid=0] [gid=0] file').entries[0]
    assert 'gid' not in e.attrs
    assert e.target == '[gid' and e.host == '0] file'


def test_directory_not_decided_by_parser(tmp_path):
    assert parse(str(tmp_path)).entries[0].kind == 'file'


def test_source_name_and_lines():
    p = parse('\n# ignored\na\nb', source_name='demo')
    assert p.source_name == 'demo'
    assert [e.line for e in p.entries] == [3, 4]


@pytest.mark.parametrize('newline', ['\r\n', '\r'])
def test_normalized_continuation_lines(newline):
    text = '[search=$ROOT \\\nuid=0] \\\n$HOST\n/a={\n  payload\n\\}\n}\n'
    assert parse(text.replace('\n', newline)) == parse(text)


def test_only_one_leading_bom_is_stripped():
    parsed = parse('\ufeff\ufeffhost\n/a={\n\ufeffpayload\n}\n')
    assert parsed.entries[0].host == '\ufeffhost'
    assert parsed.entries[1].inline_content == '\ufeffpayload\n'
