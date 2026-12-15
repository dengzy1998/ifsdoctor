import pytest

from conftest import BOOT, SCRIPT, codes
from ifsdoctor.rules import KNOWN_ATTRIBUTES, RULE_INFO


def test_clean(lint):
    assert lint().findings == []


def test_unknown(lint):
    assert 'W001' in codes(lint('[frobnicate=3] /a={\nx\n}'))


def test_unused_attribute(lint):
    assert 'W001' in codes(lint('[typo]'))


@pytest.mark.parametrize('attr', ['data=copy', 'code=uip', 'ifs_csa', '+compress', 'compress=lzo', 'compress', '-compress'])
def test_known_attributes(lint, attr):
    assert 'W001' not in codes(lint(f'[{attr}] /a={{\nx\n}}'))


def test_known_table():
    expected = '''autoso cd chain cksum dperms drop filter gid image keepsection
    linker module mount mtime pagesizes perms phys_align physical prefix ram search
    sha256 sha512 type uid virtual autolink big_pages bigendian dupignore followlink
    include keeplinked optional page_align raw script compress ifs_csa code data'''
    assert KNOWN_ATTRIBUTES == set(expected.split())


def test_missing(lint):
    result = lint('missing')
    f = next(f for f in result.findings if f.code == 'E001')
    assert f.severity == 'error' and 'missing' in f.message and 'line' in f.message and 'searched:' in f.message


def test_present(lint, tmp_path):
    (tmp_path / 'ok').write_text('ok')
    assert 'E001' not in codes(lint('ok'))


def test_optional(lint):
    result = codes(lint('[+optional] missing'))
    assert 'I002' in result and 'E001' not in result


def test_optional_disabled(lint):
    assert 'E001' in codes(lint('[-optional] missing'))


@pytest.mark.parametrize('extra,duplicate', [('', True), ('[+dupignore]', False), ('[-dupignore]', True)])
def test_duplicate(lint, extra, duplicate):
    assert ('E003' in codes(lint('/a={\nx\n}\n' + extra + ' /a={\ny\n}'))) == duplicate


def test_no_duplicate(lint):
    assert 'E003' not in codes(lint('/a={\nx\n}\n/b={\ny\n}'))


def test_no_bootstrap(lint):
    assert 'E004' in codes(lint(SCRIPT, clean=False))


@pytest.mark.parametrize('attr', ['virtual=aarch64le,raw', 'physical=0x1000'])
def test_bootstrap_present(lint, attr):
    assert 'E004' not in codes(lint(BOOT.replace('virtual=aarch64le,raw', attr) + SCRIPT, clean=False))


def test_no_procnto(lint):
    assert 'E005' in codes(lint(BOOT.replace('procnto-smp', 'shell') + SCRIPT, clean=False))


def test_procnto_env_and_path(lint):
    assert 'E005' not in codes(lint(BOOT.replace('PATH=/proc/boot procnto-smp', '[+session] X=1 Y=2 /proc/boot/procnto-smp') + SCRIPT, clean=False))


def test_procnto_only_first_token(lint):
    assert 'E005' in codes(lint(BOOT.replace('procnto-smp', 'echo procnto-smp') + SCRIPT, clean=False))


def test_boot_order(lint):
    assert 'W006' in codes(lint(BOOT.replace('startup-test', 'echo hi') + SCRIPT, clean=False))


def test_boot_comments(lint):
    assert 'W006' not in codes(lint(BOOT.replace('startup-test', '# hi\n\n A=1 /boot/startup-test') + SCRIPT, clean=False))


def test_no_script(lint):
    assert 'W007' in codes(lint(BOOT, clean=False))


def test_script_disabled(lint):
    assert 'W007' in codes(lint(BOOT + SCRIPT.replace('+script', '-script'), clean=False))


def test_missing_program(lint):
    assert 'E008' in codes(lint('[+script] /script={\n[+session] [pri=10] A=1 B="two words" absent&\n}'))


@pytest.mark.parametrize('program', ['app', '/proc/boot/app', '/boot/app'])
def test_present_program(lint, program):
    assert 'E008' not in codes(lint(f'/proc/boot/app={{\npayload\n}}\n[+script] /script={{\n{program} &\n}}'))


def test_relative_program_path_exact(lint):
    assert 'E008' in codes(lint('/proc/boot/app={\nx\n}\n[+script] /s={\nboot/app\n}'))


def test_builtins(lint):
    assert 'E008' not in codes(lint('[+script] /s={\nreopen /dev/ser1\nwaitfor /dev\non -p1 app\numask 022\ncd /\nexport A=1\necho hello\nset x\nunset x\nexec app\n# comment\n}'))


def test_boot_not_script(lint):
    assert 'E008' not in codes(lint())


def test_undefined_once(lint):
    result = lint('$ABSENT\n$ABSENT\n${OTHER}')
    assert [(f.line, f.code) for f in result.findings if f.code == 'W009'] == [(8, 'W009'), (10, 'W009')]


def test_defined_empty(lint):
    assert 'W009' not in codes(lint('$EMPTY', env={'EMPTY': ''}))


def test_large_invalid_uid(lint):
    assert 'E010' in codes(lint('[uid=' + '9' * 5000 + '] /a={\nx\n}'))


@pytest.mark.parametrize('attr', ['uid=65536', 'uid=-1', 'gid=bad!', 'perms=0999', 'dperms=22', 'type=wat', 'sha256=ab', 'sha512=ab', 'virtual=', 'uid'])
def test_invalid_values(lint, attr):
    assert 'E010' in codes(lint(f'[{attr}] /a={{\nx\n}}'))


@pytest.mark.parametrize('attr', ['uid=0', 'uid=65535', 'gid=daemon-user', 'uid=_system', 'perms=755', 'perms=04755', 'perms=00755', 'dperms=0700', 'type=fifo', 'sha256=' + 'aF'*32, 'sha512=' + '12'*64, 'virtual=x86_64,bios'])
def test_valid_values(lint, attr):
    assert 'E010' not in codes(lint(f'[{attr}] /a={{\nx\n}}'))


@pytest.mark.parametrize('perms', ['04755', '02755', '06755'])
def test_privilege(lint, perms):
    result = lint(f'[perms={perms} uid=admin] /a={{\nx\n}}')
    assert 'W011' in codes(result)
    assert 'admin' in next(f.message for f in result.findings if f.code == 'W011')


def test_no_privilege(lint):
    assert 'W011' not in codes(lint('[perms=0755] /a={\nx\n}'))


def test_world_writable_boot(lint):
    assert 'W012' in codes(lint('[perms=0666] /proc/boot/a={\nx\n}'))


def test_world_writable_exec(lint, tmp_path):
    (tmp_path / 'app').write_text('x')
    assert 'W012' in codes(lint('[perms=0777] /usr/bin/app=app'))


def test_world_writable_nonexec_outside_boot(lint):
    assert 'W012' not in codes(lint('[perms=0666] /etc/a={\nx\n}'))


@pytest.mark.parametrize('dest,broken', [('/a', False), ('a', False), ('/missing', True), ('../missing', True)])
def test_links(lint, dest, broken):
    assert ('W013' in codes(lint(f'/a={{\nx\n}}\n[type=link] /link={dest}'))) == broken


def test_raw_large(lint, tmp_path):
    (tmp_path / 'big').write_bytes(b'x' * (1024 * 1024 + 1))
    assert 'W014' in codes(lint('[+raw] big'))
    assert 'W014' not in codes(lint('[+raw +compress] big'))


def test_bootstrap_proxy(lint):
    large = BOOT.replace('startup-test', '# ' + 'x'*4096 + '\nstartup-test')
    assert 'W015' in codes(lint(large + SCRIPT, clean=False))
    assert 'W015' not in codes(lint(large.replace('[virtual', '[+compress virtual') + SCRIPT, clean=False))


def test_size_summary_is_not_finding(lint):
    assert 'I016' not in codes(lint())


def test_directory_cap(lint, tmp_path, monkeypatch):
    import ifsdoctor.analyze as module
    monkeypatch.setattr(module, 'MAX_DIRECTORY_FILES', 2)
    folder = tmp_path / 'data'
    folder.mkdir()
    for name in ['a', 'b', 'c']:
        (folder / name).write_text(name)
    result = lint('/data=data')
    assert 'I017' in codes(result)
    assert len(result.resolved[-1].entry.children) == 2


def test_findings_sorted(lint):
    result = lint('[perms=0999 frobnicate=3] missing', clean=False)
    assert result.findings == sorted(result.findings, key=lambda f: (f.line is None, f.line or 0, f.code))


def test_rule_info_codes():
    assert set(RULE_INFO) == {'W001', 'E001', 'I002', 'E003', 'E004', 'E005', 'W006', 'W007',
                              'E008', 'W009', 'E010', 'W011', 'W012', 'W013', 'W014', 'W015', 'I017'}


@pytest.mark.parametrize('code', RULE_INFO)
def test_rule_info_metadata(code):
    info = RULE_INFO[code]
    assert set(info) == {'severity', 'title', 'rationale'}
    assert info['severity'] == {'E': 'error', 'W': 'warning', 'I': 'info'}[code[0]]
    assert info['title'].strip() and info['rationale'].strip()


@pytest.mark.parametrize('code,text', [('W001', '[typo]'), ('E001', 'missing'),
                                      ('I002', '[+optional] missing')])
def test_emission_uses_registry_severity(lint, monkeypatch, code, text):
    monkeypatch.setitem(RULE_INFO[code], 'severity', 'info' if code != 'I002' else 'warning')
    finding = next(f for f in lint(text).findings if f.code == code)
    assert finding.severity == RULE_INFO[code]['severity']


def test_directory_cap_uses_registry_severity(lint, tmp_path, monkeypatch):
    monkeypatch.setattr('ifsdoctor.analyze.MAX_DIRECTORY_FILES', 0)
    monkeypatch.setitem(RULE_INFO['I017'], 'severity', 'warning')
    folder = tmp_path / 'data'
    folder.mkdir()
    (folder / 'file').write_text('payload')
    finding = next(f for f in lint('/data=data').findings if f.code == 'I017')
    assert finding.severity == 'warning'
