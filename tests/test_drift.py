import asyncio
import json
import os
import sqlite3
import threading
from unittest.mock import patch

import pytest

from warden import drift
from warden.core import Controller, Scope
from warden.errors import Rejected


def _snapshot(tmp_path, rows, name='baseline.sqlite'):
    path = tmp_path / name
    connection = sqlite3.connect(path)
    connection.execute('CREATE TABLE candidates(job TEXT, tool TEXT, profile TEXT, kind TEXT, '
                       'value TEXT, raw TEXT, anomalies TEXT, verified INTEGER, proof TEXT, evidence TEXT)')
    connection.executemany('INSERT INTO candidates VALUES(?,?,?,?,?,?,?,?,?,?)',
                           [('j', 'nmap', 'unauth', kind, value, '', '[]', 0, None, '{}')
                            for kind, value in rows])
    connection.commit()
    connection.close()
    return str(path)


def _controller(*rows):
    controller = Controller(Scope(['lab.invalid']), True)
    for kind, value in rows:
        controller.candidates.append({'job': 'j', 'tool': 'nmap', 'profile': 'unauth', 'kind': kind,
                                      'value': value, 'raw': '', 'anomalies': [], 'verified': False,
                                      'proof': None, 'evidence': {}})
    return controller


def test_diff_reports_added_and_removed_candidates(tmp_path):
    baseline = _snapshot(tmp_path, [('asset', 'a.lab.invalid'), ('endpoint', 'http://a/old')])
    controller = _controller(('asset', 'a.lab.invalid'), ('endpoint', 'http://a/new'))
    result = controller.diff_snapshot(baseline)
    assert result['baseline_total'] == result['current_total'] == 2
    assert result['common'] == 1
    assert result['added'] == [{'kind': 'endpoint', 'value': 'http://a/new'}]
    assert result['removed'] == [{'kind': 'endpoint', 'value': 'http://a/old'}]


def test_diff_can_compare_two_snapshots_and_filter_kind(tmp_path):
    old = _snapshot(tmp_path, [('asset', 'a'), ('service', '127.0.0.1:22')], 'old.sqlite')
    new = _snapshot(tmp_path, [('asset', 'b'), ('service', '127.0.0.1:22')], 'new.sqlite')
    both = drift.diff_files(old, new)
    assert both['added'] == [{'kind': 'asset', 'value': 'b'}]
    assert both['removed'] == [{'kind': 'asset', 'value': 'a'}]
    assets = drift.diff_files(old, new, 'asset')
    assert assets['added_count'] == assets['removed_count'] == 1
    services = drift.diff_files(old, new, 'service')
    assert services['added'] == services['removed'] == []


def test_diff_truncates_display_but_keeps_totals(tmp_path):
    baseline = _snapshot(tmp_path, [('asset', 'old')])
    controller = _controller(*[('asset', f'host{i}.lab.invalid') for i in range(20)])
    result = controller.diff_snapshot(baseline, limit=5)
    assert result['added_count'] == 20
    assert len(result['added']) == 5 and result['display_truncated'] is True


def test_diff_rejects_bad_inputs(tmp_path):
    missing = str(tmp_path / 'missing.sqlite')
    with pytest.raises(Rejected, match='cannot read snapshot'):
        drift.read_candidates(missing)
    junk = tmp_path / 'junk.sqlite'
    junk.write_text('not a database')
    with pytest.raises(Rejected, match='not a Warden snapshot'):
        drift.read_candidates(str(junk))
    target = _snapshot(tmp_path, [('asset', 'a')])
    link = tmp_path / 'link.sqlite'
    link.symlink_to(target)
    with pytest.raises(Rejected, match='symlink'):
        drift.read_candidates(str(link))
    with pytest.raises(Rejected, match='invalid candidate kind'):
        drift.read_candidates(target, 'unknown')
    controller = _controller()
    with pytest.raises(Rejected, match='between 1 and 1000'):
        controller.diff_snapshot(target, limit=0)


def _job_metadata(path, dropped=0, state='succeeded'):
    with sqlite3.connect(path) as connection:
        connection.execute('CREATE TABLE jobs(dropped INTEGER, state TEXT)')
        connection.execute('INSERT INTO jobs VALUES(?,?)', (dropped, state))


@pytest.mark.parametrize('dropped,state,expected', [(0, 'succeeded', False), (2, 'succeeded', True),
                                                  (0, 'running', True), (0, 'failed', True)])
def test_file_diff_uses_saved_job_metadata_not_unrelated_live_state(tmp_path, dropped, state, expected):
    old = _snapshot(tmp_path, [('asset', 'a')], 'old.sqlite')
    new = _snapshot(tmp_path, [('asset', 'b')], 'new.sqlite')
    _job_metadata(old, dropped, state)
    _job_metadata(new)
    controller = _controller()
    controller.dropped = 999
    result = controller.diff_snapshot(old, against=new)
    assert result['incomplete'] is expected
    assert result['completeness']['baseline']['dropped'] == dropped
    assert result['completeness']['current']['dropped'] == 0


def test_legacy_snapshot_completeness_is_unknown(tmp_path):
    path = _snapshot(tmp_path, [('asset', 'a')])
    result = _controller().diff_snapshot(path)
    assert result['incomplete'] is None
    assert not result['completeness']['baseline']['available']


def test_snapshot_read_streams_selected_kind_and_fails_without_partial_results(tmp_path, monkeypatch):
    path = _snapshot(tmp_path, [('asset', 'a'), ('asset', 'b'), ('endpoint', 'http://x/')])
    monkeypatch.setattr(drift, 'MAX_SNAPSHOT_ROWS', 1)
    assert drift.read_candidates(path, 'endpoint') == {('endpoint', 'http://x/')}
    with pytest.raises(Rejected, match='row budget'):
        drift.read_candidates(path)
    monkeypatch.setattr(drift, 'MAX_IDENTITY_BYTES', 3)
    with pytest.raises(Rejected, match='memory budget'):
        drift.read_candidates(path, 'endpoint')
    with pytest.raises(Rejected, match='identity budget'):
        _controller(('asset', 'a'), ('asset', 'b')).diff_snapshot(path)


def test_snapshot_read_has_processing_deadline_and_rejects_malformed_identities(tmp_path, monkeypatch):
    malformed = _snapshot(tmp_path, [('unknown-kind', 'a')], 'malformed.sqlite')
    with pytest.raises(Rejected, match='invalid candidate identity'):
        drift.read_candidates(malformed)
    path = _snapshot(tmp_path, [('asset', 'a')])
    monkeypatch.setattr(drift, 'MAX_QUERY_SECONDS', 0)
    with pytest.raises(Rejected, match='processing budget'):
        drift.read_candidates(path)
    with pytest.raises(Rejected, match='invalid candidate kind'):
        drift.diff_files(path, path, kind=[])


def test_sqlite_rejects_oversized_values_before_python_materialization(tmp_path, monkeypatch):
    path = _snapshot(tmp_path, [('endpoint', 'x' * 4096)])
    monkeypatch.setattr(drift, 'MAX_SQLITE_VALUE_BYTES', 1024)
    with pytest.raises(Rejected, match='not a Warden snapshot'):
        drift.read_candidates(path)


def test_snapshot_changed_during_comparison_is_rejected(tmp_path):
    path = _snapshot(tmp_path, [('asset', 'a')])
    metadata = drift._metadata

    def changed(connection):
        result = metadata(connection)
        before = os.stat(path)
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1))
        return result

    with patch('warden.drift._metadata', side_effect=changed), pytest.raises(Rejected, match='changed during'):
        drift.read_candidates(path)


def test_live_wal_is_not_silently_read_as_an_older_immutable_snapshot(tmp_path):
    path = tmp_path / 'wal.sqlite'
    connection = sqlite3.connect(path)
    try:
        connection.execute('PRAGMA journal_mode=WAL')
        connection.execute('CREATE TABLE candidates(kind TEXT, value TEXT)')
        connection.execute('INSERT INTO candidates VALUES(?,?)', ('asset', 'new'))
        connection.commit()
        with pytest.raises(Rejected, match='live SQLite journal'):
            drift.read_candidates(str(path))
    finally:
        connection.close()
    assert drift.read_candidates(str(path)) == {('asset', 'new')}


def test_async_diff_freezes_live_state_before_threaded_snapshot_io(tmp_path):
    async def scenario():
        path = _snapshot(tmp_path, [('asset', 'a')])
        controller = _controller(('asset', 'a'), ('asset', 'before'))
        entered, release = threading.Event(), threading.Event()
        read = drift.read_snapshot

        def delayed(*args):
            entered.set()
            assert release.wait(3)
            with pytest.raises(RuntimeError):
                asyncio.get_running_loop()
            return read(*args)

        with patch('warden.drift.read_snapshot', side_effect=delayed):
            task = asyncio.create_task(controller.diff_snapshot_async(path))
            try:
                assert await asyncio.to_thread(entered.wait, 2)
                controller.candidates.append({'kind': 'asset', 'value': 'after'})
                controller.dropped = 7
                await asyncio.sleep(0)
                release.set()
                result = await asyncio.wait_for(task, 3)
                assert result['current_total'] == 2
                assert result['added'] == [{'kind': 'asset', 'value': 'before'}]
                assert result['completeness']['current']['dropped'] == 0
            finally:
                release.set()
                await asyncio.gather(task, return_exceptions=True)
                await controller.close()
    asyncio.run(scenario())


def test_diff_is_available_over_the_daemon(tmp_path):
    from warden.daemon import request, serve

    baseline = _snapshot(tmp_path, [('asset', 'old.lab.invalid')])
    scope = tmp_path / 'scope.txt'
    scope.write_text('lab.invalid\n')
    socket = tmp_path / 'daemon.sock'

    async def scenario():
        daemon = asyncio.create_task(serve(socket, scope, True, 2, 5))
        try:
            for _ in range(300):
                if socket.exists():
                    break
                await asyncio.sleep(.02)
            reply = await request(socket, {'cmd': 'diff', 'path': baseline})
            assert reply['ok'], reply
            assert reply['result']['removed'] == [{'kind': 'asset', 'value': 'old.lab.invalid'}]
            assert json.dumps(reply['result'])  # serialisable
        finally:
            daemon.cancel()
            await asyncio.gather(daemon, return_exceptions=True)

    asyncio.run(scenario())


def test_diff_long_unicode_samples_fit_the_daemon_reply_budget(tmp_path):
    from warden.daemon import request, serve

    unicode_text = '\U0001f600' * 1000
    baseline = _snapshot(tmp_path, [('endpoint', f'https://lab.invalid/old/{number}?q={unicode_text}') for number in range(100)])
    controller = _controller(*[('endpoint', f'https://lab.invalid/new/{number}?q={unicode_text}') for number in range(100)])
    scope, socket = tmp_path / 'scope.txt', tmp_path / 'daemon.sock'
    scope.write_text('lab.invalid\n')

    async def scenario():
        with patch('warden.daemon.Controller', return_value=controller):
            daemon = asyncio.create_task(serve(socket, scope, True, 2, 5))
            try:
                for _ in range(300):
                    if socket.exists():
                        break
                    await asyncio.sleep(.01)
                reply = await request(socket, {'cmd': 'diff', 'path': baseline, 'limit': 100})
                assert reply['ok'], reply
                result = reply['result']
                assert result['added_count'] == result['removed_count'] == 100
                assert result['display_truncated'] and result['display_bytes_limited']
                assert len(result['added']) < 100 and len(result['removed']) < 100
                assert len(json.dumps(reply).encode()) < 2_000_000
            finally:
                daemon.cancel()
                await asyncio.gather(daemon, return_exceptions=True)
    asyncio.run(scenario())
