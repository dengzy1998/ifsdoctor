import json
from urllib.parse import unquote

import pytest

from ifsdoctor.report import render_sarif


@pytest.mark.parametrize('source', ['folder/my build#1.build', '/tmp/配置 build.build'])
def test_sarif_uri_encoding(lint, source):
    analysis = lint('missing')
    analysis.parsed.source_name = source
    data = json.loads(render_sarif(analysis))
    uri = data['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']['uri']
    assert ' ' not in uri and '#' not in uri
    assert unquote(uri) == source


def test_sarif_deterministic(lint):
    analysis = lint('missing')
    assert render_sarif(analysis) == render_sarif(analysis)
