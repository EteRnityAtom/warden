import asyncio
import os
import re
from unittest.mock import patch

import pytest

from warden.adapters.registry import get as adapter_for
from warden.core import Controller, Scope
import httpx

import warden.local_fetch as local_fetch
from warden.local_fetch import subjs_document
from warden.meter import RequestMeter, SharedGovernor
from warden.routing import route_for


@pytest.mark.parametrize('mode', ['in-scope', 'outside', 'loop'])
def test_subjs_redirects_use_meter_and_final_url_base(mode):
    async def scenario():
        hits = []
        async def handler(reader, writer):
            try:
                header = await reader.readuntil(b'\r\n\r\n')
                path = header.split(b' ')[1].decode()
                hits.append(path)
                if path == '/old':
                    destination = ('http://outside.invalid/probe' if mode == 'outside' else
                                   '/old' if mode == 'loop' else '/new/index')
                    writer.write(f'HTTP/1.1 302 Found\r\nLocation: {destination}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'.encode())
                else:
                    body = b'<script src="app.js"></script>'
                    writer.write(f'HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode() + body)
                await writer.drain()
            finally:
                writer.close()
        server = await asyncio.start_server(handler, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        meter = RequestMeter(SharedGovernor(100, 100), Scope(['127.0.0.1/32']), 100, lambda *args, **kwargs: None)
        proxy = await meter.start()
        try:
            if mode == 'in-scope':
                document = await subjs_document(meter, proxy, f'http://127.0.0.1:{port}/old')
                assert f'http://127.0.0.1:{port}/new/app.js'.encode() in document.document
                assert meter.requests == 2 and hits == ['/old', '/new/index']
                await document.close()
            else:
                with pytest.raises(ValueError, match='HTTP|redirect limit'):
                    await subjs_document(meter, proxy, f'http://127.0.0.1:{port}/old')
                assert hits == (['/old'] if mode == 'outside' else ['/old'] * 6)
        finally:
            await meter.close()
            server.close()
            await server.wait_closed()
    asyncio.run(scenario())


def test_a_batch_whose_pages_all_loop_their_redirects_is_an_empty_result():
    """coderabbit.ai answered one 600-target batch with a redirect loop on every
    page, and the batch then failed the whole scripts stage for learning nothing."""
    async def looping(meter, proxy, target, timeout=0):
        raise ValueError('SubJS redirect limit exceeded (5)')

    async def scenario():
        with patch.object(local_fetch, '_scripts_document', looping):
            document = await local_fetch.subjs_documents(
                None, None, ['http://a.example/x', 'http://a.example/y'])
            assert document.document == b''
            assert [why for _target, why in document.skipped] == [
                'SubJS redirect limit exceeded (5)'] * 2

    asyncio.run(scenario())


def test_a_batched_subjs_job_fetches_every_page_and_serves_one_document_each(tmp_path):
    """One job covers several URLs; an unreachable page is reported, not fatal."""
    pages = {'/a': '<script src="a.js"></script>',
             '/b': '<script src="b.js"></script>'}
    hits = []

    async def handler(reader, writer):
        try:
            header = await reader.readuntil(b'\r\n\r\n')
            path = header.split(b' ')[1].decode()
            hits.append(path)
            if path in pages:
                body = pages[path].encode()
                writer.write(f'HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode() + body)
            else:
                writer.write(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            await writer.drain()
        finally:
            writer.close()

    binary = tmp_path / 'subjs'
    binary.write_text('#!/bin/sh\n'
                      'while IFS= read -r line; do\n'
                      '  [ -n "$line" ] || continue\n'
                      "  printf '%s\\n' \"$line\"\n"
                      'done\n', encoding='utf-8')
    binary.chmod(0o700)

    async def scenario():
        server = await asyncio.start_server(handler, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        urls = [f'http://127.0.0.1:{port}/a', f'http://127.0.0.1:{port}/b',
                f'http://127.0.0.1:{port}/missing']
        controller = Controller(Scope(['127.0.0.1/32']), True, parallel=1, rate_cap=20)
        try:
            with patch.dict(os.environ, {
                    'PATH': str(tmp_path) + os.pathsep + os.environ['PATH']}):
                submitted = await controller.submit(
                    'subjs', urls[0], {'timeout': 60, 'rate': 10}, stdin_values=urls)
                job = controller.jobs[submitted['id']]
                await asyncio.wait_for(asyncio.shield(job.task), 60)
            candidates = [candidate for candidate in controller.candidates
                          if candidate['job'] == job.id]
            notes = [event for event in controller.events if event['kind'] == 'job_note']
            return job, candidates, notes, urls
        finally:
            await controller.close()
            server.close()
            await server.wait_closed()

    job, candidates, notes, urls = asyncio.run(scenario())

    # Three pages fetched through the meter, two of them served to the parser.
    # (The controller's post-job OSINT read adds one more request for the target
    # page, which is why the meter count is the proof of the batch itself.)
    assert sorted(set(hits)) == ['/a', '/b', '/missing']
    assert job.stdin_targets == urls
    assert job.state == 'succeeded', job.reason
    assert len(candidates) == 2
    assert job.requests_sent == 3
    assert len(notes) == 1 and notes[0]['skipped'] == 1
    assert '/missing' in notes[0]['reason']


def test_a_host_that_refuses_every_page_is_an_empty_result(tmp_path):
    """An edge 403 on every page is no scripts, not a failed batch.

    coderabbit.ai answered 403 to all 300 subjs targets; 16 of 30 batched jobs
    failed and the deep recon run finished partial with an otherwise healthy
    JavaScript chain.
    """
    hits = []

    async def handler(reader, writer):
        try:
            header = await reader.readuntil(b'\r\n\r\n')
            hits.append(header.split(b' ')[1].decode())
            writer.write(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n'
                         b'Connection: close\r\n\r\n')
            await writer.drain()
        finally:
            writer.close()

    # A parser that finds nothing prints nothing; the refusal path serves it one
    # empty document instead of failing the job.
    binary = tmp_path / 'subjs'
    binary.write_text('#!/bin/sh\ncat > /dev/null\n', encoding='utf-8')
    binary.chmod(0o700)

    async def scenario():
        server = await asyncio.start_server(handler, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        urls = [f'http://127.0.0.1:{port}/a', f'http://127.0.0.1:{port}/b']
        controller = Controller(Scope(['127.0.0.1/32']), True, parallel=1, rate_cap=20)
        try:
            with patch.dict(os.environ, {
                    'PATH': str(tmp_path) + os.pathsep + os.environ['PATH']}):
                submitted = await controller.submit(
                    'subjs', urls[0], {'timeout': 60, 'rate': 10}, stdin_values=urls)
                job = controller.jobs[submitted['id']]
                await asyncio.wait_for(asyncio.shield(job.task), 60)
            candidates = [candidate for candidate in controller.candidates
                          if candidate['job'] == job.id]
            notes = [event for event in controller.events if event['kind'] == 'job_note']
            return job, candidates, notes
        finally:
            await controller.close()
            server.close()
            await server.wait_closed()

    job, candidates, notes = asyncio.run(scenario())

    assert sorted(set(hits)) == ['/a', '/b']
    assert job.state == 'succeeded', job.reason
    assert candidates == []
    # The refusals are reported, and the job still exits clean with nothing
    # produced instead of failing and marking the stage partial.
    refusal_notes = [note for note in notes if 'skipped' in note]
    assert len(refusal_notes) == 1 and refusal_notes[0]['skipped'] == 2
    assert '403' in refusal_notes[0]['reason']


def test_a_refusal_and_a_failed_fetch_in_one_batch_are_both_an_empty_result(monkeypatch):
    """An edge 403 plus a timed-out page is no scripts, not a failed batch.

    A batched deep recon job mixes pages the edge refuses with pages the fetch
    fails on; tolerating only an all-refusal batch failed those jobs and marked
    the whole run partial with an otherwise healthy JavaScript chain.
    """
    async def fetch(meter, proxy, target, timeout):
        if target.endswith('/refused'):
            raise ValueError('SubJS document fetch returned HTTP 403')
        raise httpx.ConnectError('All connection attempts failed')

    monkeypatch.setattr(local_fetch, '_scripts_document', fetch)

    document = asyncio.run(local_fetch.subjs_documents(
        None, 'http://127.0.0.1:1',
        ['https://lab.test/refused', 'https://lab.test/unreachable']))

    assert document.document == b''
    assert [why for _target, why in document.skipped] == [
        'SubJS document fetch returned HTTP 403', 'All connection attempts failed']


def test_a_document_warden_rejected_still_fails_the_batch(monkeypatch):
    """A rejected Location is a fetch problem, not an unreadable origin.

    Widening the tolerated set must not swallow the rejections this module
    enforces or a redirect loop of its own.
    """
    async def fetch(meter, proxy, target, timeout):
        if target.endswith('/refused'):
            raise ValueError('SubJS document fetch returned HTTP 403')
        raise ValueError('SubJS redirect is not a plain HTTP(S) URL')

    monkeypatch.setattr(local_fetch, '_scripts_document', fetch)

    with pytest.raises(ValueError, match='not a plain HTTP'):
        asyncio.run(local_fetch.subjs_documents(
            None, 'http://127.0.0.1:1',
            ['https://lab.test/refused', 'https://lab.test/redirect']))


def test_read_only_fetch_rate_limit_is_skipped_not_failed(tmp_path):
    async def handler(reader, writer):
        try:
            await reader.readuntil(b'\r\n\r\n')
            writer.write(b'HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\n'
                         b'Content-Length: 0\r\nConnection: close\r\n\r\n')
            await writer.drain()
        finally:
            writer.close()

    binary = tmp_path / 'subjs'
    binary.write_text('#!/bin/sh\ncat >/dev/null\n', encoding='utf-8')
    binary.chmod(0o700)

    async def scenario():
        server = await asyncio.start_server(handler, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        controller = Controller(Scope(['127.0.0.1/32']), True, native_mode=True,
                                parallel=1, rate_cap=20)
        try:
            with patch.dict(os.environ, {
                    'PATH': str(tmp_path) + os.pathsep + os.environ['PATH']}):
                submitted = await controller.submit(
                    'subjs', f'http://127.0.0.1:{port}/page',
                    {'timeout': 60, 'rate': 10})
                job = controller.jobs[submitted['id']]
                await asyncio.wait_for(asyncio.shield(job.task), 60)
            return job
        finally:
            await controller.close()
            server.close()
            await server.wait_closed()

    job = asyncio.run(scenario())
    assert job.state == 'succeeded', job.reason
    assert job.rate_limit_hits == 1
    assert 'HTTP 429' in job.bounded_negative


def test_batched_subjs_is_mediated_even_in_native_mode(tmp_path):
    """subjs has no proxy flag, so native mode must not hand it the network.

    Left native, subjs fetched the pages itself, spent its own 15 s timeout on
    every Cloudflare-fronted host, printed nothing, and linkfinder/secretfinder
    never received a target to parse.
    """
    hits = []

    async def handler(reader, writer):
        try:
            header = await reader.readuntil(b'\r\n\r\n')
            path = header.split(b' ')[1].decode()
            hits.append(path)
            if path == '/a':
                status, body = '200 OK', b'<script src="app.js"></script>'
            else:
                status, body = '404 Not Found', b''
            writer.write(('HTTP/1.1 ' + status + '\r\nContent-Length: '
                          + str(len(body)) + '\r\nConnection: close\r\n\r\n').encode() + body)
            await writer.drain()
        finally:
            writer.close()

    binary = tmp_path / 'subjs'
    binary.write_text('#!/bin/sh\n'
                      'while IFS= read -r line; do\n'
                      '  [ -n "$line" ] || continue\n'
                      "  printf '%s\\n' \"$line\"\n"
                      'done\n', encoding='utf-8')
    binary.chmod(0o700)

    async def scenario():
        server = await asyncio.start_server(handler, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        urls = [f'http://127.0.0.1:{port}/a', f'http://127.0.0.1:{port}/missing']
        controller = Controller(Scope(['127.0.0.1/32']), True, native_mode=True,
                                parallel=1, rate_cap=20)
        try:
            with patch.dict(os.environ, {
                    'PATH': str(tmp_path) + os.pathsep + os.environ['PATH']}):
                submitted = await controller.submit(
                    'subjs', urls[0], {'timeout': 60, 'rate': 10}, stdin_values=urls)
                job = controller.jobs[submitted['id']]
                await asyncio.wait_for(asyncio.shield(job.task), 60)
            candidates = [candidate for candidate in controller.candidates
                          if candidate['job'] == job.id]
            return job, candidates
        finally:
            await controller.close()
            server.close()
            await server.wait_closed()

    job, candidates = asyncio.run(scenario())

    assert job.use_meter is True and job.native_mode is False
    assert job.proxy_route == 'metered/mediated-fetch'
    # Both pages were fetched by the daemon through the meter, not by subjs.
    assert sorted(set(hits)) == ['/a', '/missing']
    assert job.state == 'succeeded', job.reason
    assert len(candidates) == 1


@pytest.mark.parametrize('tool, binary_name', [('linkfinder', 'linkfinder'),
                                               ('secretfinder', 'SecretFinder')])
def test_javascript_parsers_are_metered_in_native_mode(tmp_path, tool, binary_name):
    """Both parsers read the proxy from the environment, not a flag.

    Native mode ran them direct, so they fetched bundles outside the meter and
    the scope gate.
    """
    capture = tmp_path / 'capture'
    binary = tmp_path / binary_name
    binary.write_text('#!/bin/sh\nprintf "%s" "$http_proxy" > "$CAPTURE"\n', encoding='utf-8')
    binary.chmod(0o700)

    async def scenario():
        controller = Controller(Scope(['127.0.0.1/32']), True, native_mode=True,
                                parallel=1, rate_cap=20)
        try:
            with patch.dict(os.environ, {
                    'PATH': str(tmp_path) + os.pathsep + os.environ['PATH'],
                    'CAPTURE': str(capture)}):
                submitted = await controller.submit(
                    tool, 'http://127.0.0.1:9/app.js', {'timeout': 60, 'rate': 10})
                job = controller.jobs[submitted['id']]
                await asyncio.wait_for(asyncio.shield(job.task), 60)
            return job
        finally:
            await controller.close()

    job = asyncio.run(scenario())

    assert job.use_meter is True and job.native_mode is False
    assert job.proxy_route == 'metered/environment'
    assert route_for(tool, 'http://127.0.0.1:18080', False,
                     adapter_for(tool).spec) == 'environment'
    # The tool itself received a loopback proxy from the environment; the
    # daemon only exports one for the environment route.
    captured = capture.read_text().strip()
    assert re.fullmatch(r'http://127\.0\.0\.1:\d+', captured), captured


def test_subjs_fetch_ceiling_never_falls_below_the_meter_allowance(tmp_path):
    """A page slower than the parser's -t budget still reaches the parser.

    The prefetch used to hand subjs' own start-up budget (15 s, later an
    operator's native_timeout) to the HTTP client. Pages that answered between
    that budget and the meter's 30 s allowance raised ReadTimeout on every
    target; each job retried the same batch, and the stage died at the job
    deadline with the JavaScript chain empty.
    """
    async def handler(reader, writer):
        try:
            await reader.readuntil(b'\r\n\r\n')
            await asyncio.sleep(2)
            body = b'<script src="app.js"></script>'
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: ' + str(len(body)).encode()
                         + b'\r\nConnection: close\r\n\r\n' + body)
            await writer.drain()
        finally:
            writer.close()

    binary = tmp_path / 'subjs'
    binary.write_text('#!/bin/sh\n'
                      'while IFS= read -r line; do\n'
                      '  [ -n "$line" ] || continue\n'
                      "  printf '%s\n' \"$line\"\n"
                      'done\n', encoding='utf-8')
    binary.chmod(0o700)

    async def scenario():
        server = await asyncio.start_server(handler, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        url = f'http://127.0.0.1:{port}/slow'
        controller = Controller(Scope(['127.0.0.1/32']), True, native_mode=True,
                                parallel=1, rate_cap=20)
        try:
            with patch.dict(os.environ, {
                    'PATH': str(tmp_path) + os.pathsep + os.environ['PATH']}):
                submitted = await controller.submit(
                    'subjs', url, {'timeout': 60, 'rate': 10, 'native_timeout': 1})
                job = controller.jobs[submitted['id']]
                await asyncio.wait_for(asyncio.shield(job.task), 60)
            candidates = [candidate for candidate in controller.candidates
                          if candidate['job'] == job.id]
            return job, candidates
        finally:
            await controller.close()
            server.close()
            await server.wait_closed()

    job, candidates = asyncio.run(scenario())

    assert job.state == 'succeeded', job.reason
    assert len(candidates) == 1
