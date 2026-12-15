import re

from conftest import ROOT
from ifsdoctor.rules import RULE_INFO


def test_documented_codes_match_registry():
    text = (ROOT / 'docs' / 'RULES.md').read_text(encoding='utf-8')
    assert set(re.findall(r'\b[EWI]\d{3}\b', text)) == set(RULE_INFO)


def test_documented_severities_match_registry():
    text = (ROOT / 'docs' / 'RULES.md').read_text(encoding='utf-8')
    rows = re.findall(r'^\| ([EWI]\d{3}) \| (error|warning|info) \|', text, re.MULTILINE)
    assert len(rows) == len(RULE_INFO)
    assert dict(rows) == {code: info['severity'] for code, info in RULE_INFO.items()}
