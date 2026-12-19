import json
import threading
import time

import pytest

from warden.core import Controller, Rejected, Scope
from warden.domains import registrable_domain
from warden.store.candidates import CandidateStore


def test_registrable_domain_keeps_multi_label_suffixes_apart_from_subdomains():
    assert registrable_domain('tesla.com') == 'tesla.com'
    assert registrable_domain('API.Tesla.COM.') == 'tesla.com'
    assert registrable_domain('app.tesla.co.uk') == 'tesla.co.uk'
    assert registrable_domain('deep.api.tesla.co.uk') == 'tesla.co.uk'
    assert registrable_domain('192.0.2.1') == ''
    assert registrable_domain('localhost') == ''


def test_surface_groups_candidates_by_host_without_promoting_them():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'httpx', 'kind': 'asset', 'value': 'lab.invalid'},
        {'job': 'j', 'tool': 'naabu', 'kind': 'service', 'value': 'lab.invalid:443'},
        {'job': 'j', 'tool': 'katana', 'kind': 'endpoint', 'value': 'https://lab.invalid/a'},
        {'job': 'j', 'tool': 'ffuf', 'kind': 'finding_candidate',
         'value': 'https://lab.invalid/x?q=1', 'verified': False},
        {'job': 'j', 'tool': 'katana', 'kind': 'endpoint', 'value': 'https://api.lab.invalid/v1'},
        {'job': 'j', 'tool': 'katana', 'kind': 'endpoint', 'value': 'not a host value'},
    ]
    result = controller.surface_view()
    assert result['total'] == 2 and result['truncated'] is False
    lab, api = result['hosts']
    assert lab == {'host': 'lab.invalid', 'assets': 1, 'services': 1, 'endpoints': 1,
                   'findings': 1, 'priority': 16, 'parameters': ['q'],
                   'technologies': [], 'asn': [], 'waf': [],
                   'samples': ['lab.invalid', 'lab.invalid:443', 'https://lab.invalid/a',
                               'https://lab.invalid/x?q=1']}
    assert api['host'] == 'api.lab.invalid' and api['endpoints'] == 1 and api['priority'] == 2
    assert api['parameters'] == [] and api['technologies'] == []
    assert api['asn'] == [] and api['waf'] == []
    assert result['endpoints_total'] == 2 and result['endpoints_truncated'] is False
    assert result['technologies'] == [] and result['technologies_total'] == 0
    assert result['endpoints'] == [
        {'url': 'https://api.lab.invalid/v1', 'host': 'api.lab.invalid', 'params': [],
         'technologies': []},
        {'url': 'https://lab.invalid/a', 'host': 'lab.invalid', 'params': [],
         'technologies': []},
    ]
    assert next(row for row in controller.candidates
                if row['kind'] == 'finding_candidate')['verified'] is False


def test_surface_lists_open_ports_from_naabu_only():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'naabu', 'kind': 'service', 'value': 'lab.invalid:443',
         'evidence': {'record': {'host': 'lab.invalid', 'ip': '192.0.2.1',
                                  'port': 443, 'protocol': 'tcp',
                                  'service': {'product': 'nginx', 'version': '1.25'}}},
         'observations': [{'time': 100.0}]},
        {'job': 'j2', 'tool': 'naabu', 'kind': 'service', 'value': 'lab.invalid:443',
         'observations': [{'time': 300.0}]},
        {'job': 'j', 'tool': 'naabu', 'kind': 'service', 'value': 'lab.invalid:80',
         'evidence': {'record': {'port': 80, 'state': 'open'}}},
        {'job': 'j', 'tool': 'nmap', 'kind': 'service', 'value': 'lab.invalid:22'},
        {'job': 'j', 'tool': 'naabu', 'kind': 'asset', 'value': 'api.lab.invalid'},
    ]
    result = controller.surface_view()
    assert result['open_ports_total'] == 2 and result['open_ports_truncated'] is False
    rows = result['open_ports']
    assert [(row['host'], row['port']) for row in rows] == [
        ('lab.invalid', 80), ('lab.invalid', 443)]
    port_443 = rows[1]
    assert port_443['protocol'] == 'tcp' and port_443['state'] == 'open'
    assert port_443['service'] == 'nginx' and port_443['version'] == '1.25'
    assert port_443['ip'] == '192.0.2.1'
    assert port_443['first_seen'] == 100.0 and port_443['last_seen'] == 300.0
    assert rows[0]['service'] == '' and rows[0]['version'] == ''


def test_surface_carries_response_size_for_endpoint_deduplication():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://lab.invalid/a', 'raw': json.dumps({'content_length': 49})},
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://lab.invalid/b', 'raw': json.dumps({'content_length': 49})},
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://lab.invalid/c', 'raw': json.dumps({'content_length': 0})},
    ]
    result = controller.surface_view()
    assert [row.get('size') for row in result['endpoints']] == [49, 49, 0]


def test_surface_returns_all_endpoints_past_the_old_500_cap():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': f'https://lab.invalid/p{i:04d}',
         'raw': json.dumps({'content_length': 49,
                            'status_code': 500 if i == 0 else 200 if i % 2 else 404})}
        for i in range(650)
    ]
    result = controller.surface_view()
    assert result['endpoints_total'] == 650
    assert result['endpoints_truncated'] is False
    assert len(result['endpoints']) == 650
    # Same response sizes stay distinct and rows sort by status (200-500).
    assert len({row['url'] for row in result['endpoints']}) == 650
    codes = [row.get('status') for row in result['endpoints']]
    assert codes == sorted(codes)
    assert codes[-1] == 500


def test_surface_keeps_a_technology_stack_per_host_and_per_page():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://app.lab.invalid/login',
         'evidence': {'record': {'tech': ['PHP:8.2.1', 'jQuery:3.7.1']}}},
        {'job': 'j', 'tool': 'whatweb', 'kind': 'endpoint',
         'value': 'https://app.lab.invalid/dashboard',
         'evidence': {'record': {'tech': [
             {'name': 'React', 'version': '18.2.0', 'source': 'whatweb'}]}}},
    ]
    result = controller.surface_view()
    host = result['hosts'][0]
    assert [(item['name'], item['version']) for item in host['technologies']] == [
        ('jQuery', '3.7.1'), ('PHP', '8.2.1'), ('React', '18.2.0')]
    login = next(row for row in result['endpoints'] if row['url'].endswith('/login'))
    dashboard = next(row for row in result['endpoints'] if row['url'].endswith('/dashboard'))
    assert [(item['name'], item['version']) for item in login['technologies']] == [
        ('jQuery', '3.7.1'), ('PHP', '8.2.1')]
    assert [(item['name'], item['version']) for item in dashboard['technologies']] == [
        ('React', '18.2.0')]
    assert result['technologies_total'] == 3 and len(result['technologies']) == 3


def test_surface_keeps_domains_and_subdomains_separate_with_technology_rollup():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'subfinder', 'kind': 'asset', 'value': 'tesla.com'},
        {'job': 'j', 'tool': 'subfinder', 'kind': 'asset', 'value': 'api.tesla.com'},
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://app.tesla.co.uk/login',
         'evidence': {'record': {'tech': ['PHP:8.2.1']}}},
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://www.meta.com/',
         'evidence': {'record': {'tech': ['React:18.2.0']}}},
        {'job': 'j', 'tool': 'whatweb', 'kind': 'endpoint',
         'value': 'https://api.meta.com/v1',
         'evidence': {'record': {'tech': [{'name': 'Angular', 'version': '17'}]}}},
        {'job': 'j', 'tool': 'naabu', 'kind': 'service', 'value': '192.0.2.1:443'},
    ]
    controller.osint.host_status.update({'api.meta.com': 200, 'www.meta.com': 200,
                                        'app.tesla.co.uk': 200, 'api.tesla.com': 200,
                                        'tesla.com': 200})
    result = controller.surface_view()
    domains = {row['domain']: row for row in result['domains']}
    assert set(domains) == {'tesla.com', 'tesla.co.uk', 'meta.com'}
    assert result['domains_total'] == 3 and result['domains_truncated'] is False
    tesla = domains['tesla.com']
    assert tesla['apex'] == 'tesla.com'
    assert tesla['host_count'] == 2 and tesla['subdomains'] == 1
    assert tesla['assets'] == 2 and tesla['endpoints'] == 0
    assert [row['host'] for row in result['subdomains']] == [
        'api.meta.com', 'www.meta.com', 'app.tesla.co.uk', 'api.tesla.com']
    uk = domains['tesla.co.uk']
    assert uk['apex'] is None and uk['subdomains'] == 1
    assert [(item['name'], item['version']) for item in uk['technologies']] == [('PHP', '8.2.1')]
    meta = domains['meta.com']
    assert meta['subdomains'] == 2
    assert [item['name'] for item in meta['technologies']] == ['Angular', 'React']
    assert all(row['domain'] != '192.0.2.1' for row in result['subdomains'])


def test_domain_rollups_only_count_live_hosts():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'subfinder', 'kind': 'asset', 'value': 'dead.lab.invalid'},
        {'job': 'j', 'tool': 'subfinder', 'kind': 'asset', 'value': 'gone.lab.invalid'},
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://live.lab.invalid/x',
         'evidence': {'record': {'status_code': 200}}},
    ]
    result = controller.surface_view()
    assert result['domains_total'] == 1
    domain = result['domains'][0]
    assert domain['domain'] == 'lab.invalid'
    assert domain['host_count'] == 1 and domain['subdomains'] == 1
    assert domain['apex'] is None
    assert result['subdomains_total'] == 1 and result['subdomains_hidden'] == 2


def test_surface_marks_osint_crawled_hosts_live_without_a_probe():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.osint.host_status.update({'docs.lab.invalid': 200, 'lab.invalid': 301,
                                        '192.0.2.1': 200})
    result = controller.surface_view()
    rows = {row['host']: row for row in result['subdomains']}
    assert list(rows) == ['docs.lab.invalid']
    assert rows['docs.lab.invalid']['domain'] == 'lab.invalid'
    assert rows['docs.lab.invalid']['status'] == 200
    assert rows['docs.lab.invalid']['live'] is True
    assert result['subdomains_live'] == 1
    assert result['subdomain_status_counts'] == {'2': 1}


def test_surface_search_filters_subdomains_before_the_limit():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': f'https://api{n}.lab.invalid/x',
         'evidence': {'record': {'status_code': 200}}}
        for n in range(5)
    ] + [
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://www.lab.invalid/x',
         'evidence': {'record': {'status_code': 200}}},
    ]
    result = controller.surface_view(limit=3, search='api')
    assert result['subdomains_total'] == 6
    assert result['subdomains_matched'] == 5 and result['subdomains_truncated'] is True
    assert len(result['subdomains']) == 3
    assert all('api' in row['host'] for row in result['subdomains'])
    assert controller.surface_view(search='www')['subdomains_matched'] == 1
    with pytest.raises(Rejected, match='surface search'):
        controller.surface_view(search='x' * 257)


def test_surface_snapshot_serves_a_cached_view_and_marks_newer_data_stale():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://api.lab.invalid/x',
         'evidence': {'record': {'status_code': 200}}},
    ]
    calls = []
    real = controller.surface_view

    def counted(limit=1000, search='', **kwargs):
        calls.append((limit, search))
        return real(limit, search=search, **kwargs)

    controller.surface_view = counted
    first = controller.surface_snapshot(1000, '', max_age=60)
    assert controller.surface_snapshot(1000, '', max_age=60)['subdomains'] == first['subdomains']
    assert calls == [(10000, '')]
    searched = controller.surface_snapshot(1000, 'api', max_age=60)
    assert [row['host'] for row in searched['subdomains']] == ['api.lab.invalid']
    controller.surface_snapshot(1000, 'lab', max_age=60)
    assert calls == [(10000, '')]
    controller.candidates.append({'job': 'j', 'tool': 't', 'kind': 'asset',
                                  'value': 'new.lab.invalid'})
    stale = controller.surface_snapshot(1000, '', max_age=60)
    assert stale['stale'] is True and len(calls) == 1
    controller.surface_snapshot(1000, '', max_age=0)
    assert len(calls) == 2


def test_surface_snapshot_background_build_returns_before_the_walk_finishes():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://api.lab.invalid/x',
         'evidence': {'record': {'status_code': 200}}},
    ]
    real = controller.surface_view
    started = threading.Event()

    def slow(limit=1000, search='', **kwargs):
        started.set()
        time.sleep(0.25)
        return real(limit, search=search, **kwargs)

    controller.surface_view = slow
    immediate = controller.surface_snapshot(1000, '', background=True)
    assert immediate['building'] is True and immediate['subdomains_total'] == 0
    assert started.wait(1)
    finished = None
    for _ in range(60):
        finished = controller.surface_snapshot(1000, '', background=True)
        if not finished.get('building'):
            break
        time.sleep(0.05)
    assert finished['subdomains_total'] == 1


def test_surface_snapshot_search_finds_a_match_ranked_beyond_the_old_10k_cache_window():
    controller = Controller(Scope(['lab.invalid']), True)
    # 10,000 live hosts sort ahead of the needle purely by host name; the
    # needle itself must still rank after every one of them to reproduce the
    # exact window the old cache truncated at.
    controller.osint.host_status.update(
        {f'host{index:05d}.lab.invalid': 200 for index in range(10_000)})
    controller.osint.host_status['zzz-needle.lab.invalid'] = 200
    result = controller.surface_snapshot(50, 'zzz-needle', max_age=60)
    assert result['subdomains_matched'] == 1
    assert [row['host'] for row in result['subdomains']] == ['zzz-needle.lab.invalid']
    # The unfiltered page size is still honoured for a non-matching search.
    unfiltered = controller.surface_snapshot(50, '', max_age=60)
    assert unfiltered['subdomains_total'] == 10_001
    assert len(unfiltered['subdomains']) == 50


def test_surface_limit_is_validated_and_reported():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'httpx', 'kind': 'asset', 'value': f'h{index}.lab.invalid'}
        for index in range(3)
    ]
    result = controller.surface_view(limit=2)
    assert result['total'] == 3 and result['truncated'] is True and len(result['hosts']) == 2
    for value in (0, 10_001, True, '3'):
        with pytest.raises(Rejected, match='surface limit'):
            controller.surface_view(value)


def test_surface_snapshot_caches_compact_rows_not_response_dicts():
    """The cached snapshot must not keep one response dict per host.

    A response dict per host (plus a second copy of the host, endpoint and
    technology tables) is what let a 1.75M-candidate campaign's snapshot grow to
    gigabytes. The cache keeps compact records and expands only the page.
    """
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': f'https://h{index}.lab.invalid/p?q={index}',
         'evidence': {'record': {'status_code': 200, 'content_length': index}}}
        for index in range(5)
    ]
    page = controller.surface_snapshot(3, '', max_age=60)
    cached = next(iter(controller._surface_cache.values()))[2]
    assert all(not isinstance(row, dict) for row in cached['subdomains'])
    assert all(isinstance(row, dict) for row in page['subdomains'])
    # The page keeps its response shape and only the requested number of rows.
    assert len(page['subdomains']) == 3 and len(page['hosts']) == 3
    assert page['subdomains_matched'] == 5 and page['subdomains_truncated'] is True
    assert page['hosts'][0]['endpoints'] == 1
    assert page['hosts'][0]['status'] == 200


def test_surface_treats_any_http_answer_as_live_inventory():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': f'https://h{code}.lab.invalid/',
         'evidence': {'record': {'status_code': code}}}
        for code in (200, 301, 404, 500)
    ] + [
        {'job': 'j', 'tool': 'subfinder', 'kind': 'asset', 'value': 'gone.lab.invalid'},
    ]
    result = controller.surface_view()
    assert {row['host'] for row in result['subdomains']} == {
        'h200.lab.invalid', 'h301.lab.invalid', 'h404.lab.invalid', 'h500.lab.invalid'}
    assert result['subdomains_hidden'] == 1
    assert result['subdomain_status_counts'] == {'2': 1, '3': 1, '4': 1, '5': 1}


def test_surface_hides_dead_hosts_and_prune_removes_them_from_the_store(tmp_path):
    store = CandidateStore(tmp_path / "candidates.sqlite")
    controller = Controller(Scope(['lab.invalid']), True, candidate_store=store)
    controller.candidates = [
        {'job': 'j', 'tool': 'subfinder', 'kind': 'asset', 'value': 'dead.lab.invalid'},
        {'job': 'j', 'tool': 'subfinder', 'kind': 'asset', 'value': 'live.lab.invalid'},
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://live.lab.invalid/x',
         'evidence': {'record': {'status_code': 200}}},
    ]
    result = controller.surface_view()
    assert [row['host'] for row in result['subdomains']] == ['live.lab.invalid']
    assert result['subdomains_total'] == 1 and result['subdomains_hidden'] == 1
    pruned = controller.prune_dead_candidates()
    assert pruned['removed'] == 1 and pruned['kept'] == 2
    assert sorted(row['value'] for row in controller.candidates) == [
        'https://live.lab.invalid/x', 'live.lab.invalid']
    cleared = controller.clear_database()
    assert cleared['removed'] == 2 and len(controller.candidates) == 0
    assert controller.surface_view()['subdomains_hidden'] == 0


def test_surface_caps_domain_rows_at_the_response_window():
    """A huge campaign must not return every domain row in one API response."""
    controller = Controller(Scope(['example'], enforce=False), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': f'https://h{index}.d{index}.example/',
         'evidence': {'record': {'status_code': 200}}}
        for index in range(501)
    ]
    result = controller.surface_view(limit=10)
    assert len(result['domains']) == 500
    assert result['domains_total'] == 501
    assert result['domains_truncated'] is True


def test_surface_snapshot_search_matches_a_technology_name():
    controller = Controller(Scope(['lab.invalid']), True)
    controller.candidates = [
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://app.lab.invalid/login',
         'evidence': {'record': {'tech': ['PHP:8.2.1'], 'status_code': 200}}},
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://api.lab.invalid/v1',
         'evidence': {'record': {'tech': ['React:18.2.0'], 'status_code': 200}}},
    ]
    result = controller.surface_snapshot(50, 'php', max_age=60)
    assert [row['host'] for row in result['subdomains']] == ['app.lab.invalid']
    assert result['subdomains_matched'] == 1
    # The cached row keeps compact technology records; only the page expands
    # them back into the response dicts the console reads.
    cached = next(iter(controller._surface_cache.values()))[2]
    assert all(not isinstance(item, dict) for row in cached['subdomains']
               for item in row.technologies)
    assert result['subdomains'][0]['technologies'] == [
        {'name': 'PHP', 'version': '8.2.1', 'source': 'httpx',
         'url': 'https://app.lab.invalid/login'}]


def test_surface_snapshot_reports_its_age_and_next_refresh(tmp_path):
    """The console must be able to tell live rows from a 15-minute-old cache."""
    store = CandidateStore(tmp_path / "candidates.sqlite")
    controller = Controller(Scope(['lab.invalid']), True, candidate_store=store)
    controller.candidates = [
        {'job': 'j', 'tool': 'httpx', 'kind': 'endpoint',
         'value': 'https://live.lab.invalid/',
         'evidence': {'record': {'status_code': 200}}}]
    first = controller.surface_snapshot(max_age=60)
    assert first['stale'] is False and first['building'] is False
    assert first['generated_at'] > 0 and first['age'] >= 0
    assert first['max_age'] == 60 and first['expires_in'] > 0
    # A cached page stays fresh until the timer expires or the log moves on.
    assert controller.surface_snapshot(max_age=60)['stale'] is False
    controller.candidates = [
        {'job': 'j2', 'tool': 'subfinder', 'kind': 'asset',
         'value': 'new.lab.invalid'}]
    assert controller.surface_snapshot(max_age=60)['stale'] is True
    forced = controller.surface_snapshot(max_age=60, background=True, refresh=True)
    assert forced['building'] is True and forced['stale'] is True
    # The background walk publishes a fresh snapshot for the next request.
    for _ in range(300):
        result = controller.surface_snapshot(max_age=60)
        if not result.get('building') and result.get('stale') is False:
            break
        time.sleep(0.01)
    assert result['stale'] is False
    assert result['generated_at'] >= first['generated_at']
