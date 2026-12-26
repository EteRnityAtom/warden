import pytest

from warden.param_catalog import catalog_view, extension_family
from warden.triage import BUCKETS, triage


def test_catalog_is_persisted_with_reviewable_sources_and_attack_families():
    catalog = catalog_view()
    assert catalog['schema'] == 1
    assert catalog['parameter_count'] > 300
    assert catalog['extension_count'] >= 50
    assert {'sqli', 'xss', 'ssrf', 'redirect', 'traversal', 'xxe', 'crlf', 'nosql'} <= set(catalog['categories'])
    assert any('portswigger.net' in source['url'] for source in catalog['sources'])
    assert any('seclists' in source['url'].lower() for source in catalog['sources'])
    assert extension_family('zip') == 'archive'
    assert extension_family('png') == 'image'
    assert extension_family('js') == 'script'
    assert extension_family('plist') == 'config'
    assert extension_family('pem') == 'crypto'
    assert extension_family('log') == 'log'
    assert 'sleep' in catalog['categories']['sqli']['parameters']
    assert 'checkout_url' in catalog['categories']['redirect']['parameters']
    assert 'confirmation_code' in catalog['categories']['idor']['parameters']


def test_triage_sorts_parameter_and_static_extension_groups_separately():
    values = [
        'https://lab.test/product?id=7&url=https%3A%2F%2Fexample.test%2F',
        'https://lab.test/file?path=..%2F..%2Fetc%2Fpasswd',
        'https://lab.test/search?q=hello',
        'https://lab.test/static/logo.png',
        'https://lab.test/export.zip',
        'https://lab.test/app.js?next=%2Fhome',
        'https://lab.test/plain?unmapped=1',
    ]
    result = triage(values, unique='url')
    assert result['extension_counts'] == {'js': 1, 'png': 1, 'zip': 1}
    assert result['extension_families'] == {'archive': 1, 'image': 1, 'script': 1}
    assert result['static_count'] == 3
    assert result['parameterized'] == 5
    assert result['endpoint_count'] == 7
    assert result['extension_samples']['zip'] == ['https://lab.test/export.zip']
    assert triage(values, unique='url', extension='zip')['urls'] == [
        'https://lab.test/export.zip',
    ]
    assert triage(values, unique='url', extension='image')['urls'] == [
        'https://lab.test/static/logo.png',
    ]
    without_static = triage(values, unique='url', exclude_static=True)
    assert all(not value.endswith(('.png', '.zip', '.js')) for value in without_static['urls'])
    assert without_static['static_filtered'] == 3

    assert triage(values, unique='url', bucket='traversal')['urls'] == [
        'https://lab.test/file?path=..%2F..%2Fetc%2Fpasswd',
    ]
    ssrf_urls = triage(values, unique='url', bucket='ssrf')['urls']
    assert 'https://lab.test/product?id=7&url=https%3A%2F%2Fexample.test%2F' in ssrf_urls
    assert 'https://lab.test/app.js?next=%2Fhome' in ssrf_urls
    assert triage(values, unique='url', bucket='all')['buckets']['generic'] == 1


def test_param_catalog_is_available_over_the_local_read_only_route():
    from warden.web import Handler

    view = Handler.__new__(Handler)._api('/api/param-catalog', {})
    assert view['parameter_count'] == 580
    assert view['extension_count'] == 116
    assert view['categories']['redirect']['count'] > 0


def test_catalog_accepts_leading_underscore_parameter_names():
    from warden.param_catalog import _parameter_list

    assert _parameter_list(['__proto__', '_csrf'], 'test') == ('__proto__', '_csrf')


def test_triage_rejects_unknown_extension_filters():
    with pytest.raises(ValueError, match='extension'):
        triage(['https://lab.test/a'], extension='definitely-not-a-family')


def test_catalog_endpoint_is_a_local_read_only_web_route():
    from warden.web import LOCAL_GET_ROUTES

    assert '/api/param-catalog' in LOCAL_GET_ROUTES
    assert set(BUCKETS) == {
        'sqli', 'xss', 'ssrf', 'redirect', 'traversal', 'xxe', 'crlf',
        'nosql', 'idor', 'ssti', 'cmdi', 'generic',
    }


def test_pipeline_handoff_adapts_host_service_and_url_shapes():
    from warden.pipelines import adapt_input

    assert adapt_input('sslscan', '127.0.0.1:46421') == 'https://127.0.0.1:46421'
    assert adapt_input('sslscan', 'https://127.0.0.1:46421/path') == 'https://127.0.0.1:46421/path'
    assert adapt_input('naabu', 'https://lab.test/path') == 'lab.test'
    assert adapt_input('naabu', 'lab.test:8080') == 'lab.test'
    assert adapt_input('dnsx', 'lab.test') == 'lab.test'
    assert adapt_input('katana', 'lab.test:8080') == 'https://lab.test:8080'
    assert adapt_input('url-triage', 'lab.test:8080') == 'lab.test:8080'
    assert adapt_input('subzy', 'lab.test') == 'lab.test'
    assert adapt_input('subzy', 'https://app.lab.test/path') == 'app.lab.test'
    assert adapt_input('subzy', 'lab.test:8080') == 'lab.test'


def test_pipeline_validates_extension_filter_before_launch():
    from warden.core import Controller, Rejected, Scope
    from warden.pipelines import validate

    controller = Controller(Scope(['lab.test']), True)
    base = {'version': 1, 'target': 'https://lab.test/',
            'nodes': [{'id': 'crawl', 'tool': 'katana', 'input': 'target'}]}
    checked = validate(controller, base | {'nodes': base['nodes'] + [
        {'id': 'triage', 'tool': 'url-triage', 'input': {'from': ['crawl']},
         'options': {'extension': 'zip'}}]})
    assert checked['nodes'][1]['options'] == {'extension': 'zip'}
    with pytest.raises(Rejected, match='extension'):
        validate(controller, base | {'nodes': base['nodes'] + [
            {'id': 'triage', 'tool': 'url-triage', 'input': {'from': ['crawl']},
             'options': {'extension': 'not-a-real-extension'}}]})
