import asyncio
import inspect
import json
import os
from urllib.request import Request, urlopen

import pytest
from browser_support import browser_available

from warden.daemon import serve
from warden.presets import PresetStore
from warden.web import Dashboard
from warden.wordlists import resolve_wordlist
from warden.workspaces import WorkspaceManager


def _get_json(dashboard, path):
    request = Request(f'http://127.0.0.1:{dashboard.port}{path}', headers={
        'Accept': 'application/json', 'X-Warden-Token': dashboard.token})
    with urlopen(request, timeout=20) as response:
        return json.loads(response.read())


@pytest.mark.skipif(not browser_available(), reason="Playwright and Chromium are required")
def test_web_prefix_and_wordlist_persistence_flow(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    # Windows PATH mounts under /mnt are slow to scan for every readiness row.
    monkeypatch.setenv('PATH', os.pathsep.join(
        entry for entry in os.environ.get('PATH', '').split(os.pathsep)
        if entry and not entry.startswith('/mnt/')))
    words = tmp_path / 'words.txt'
    words.write_text('admin\nlogin\n')
    saved_wordlist = str(words.resolve())
    quick_hits = str(resolve_wordlist('@quick-hits'))

    async def scenario():
        sock = tmp_path / 'external.sock'
        daemon = asyncio.create_task(serve(sock, None, True, 3, 5, native_mode=True,
                                           enforce_scope=False))
        dashboard = None
        try:
            for _ in range(300):
                if sock.exists():
                    break
                await asyncio.sleep(.02)
            assert sock.exists(), 'daemon socket did not appear'
            dashboard = Dashboard(
                sock, workspace_manager=WorkspaceManager(tmp_path / 'managed'),
                profiles={'external': sock}, preset_store=PresetStore(tmp_path / 'presets')).start()

            async def api(path):
                return await asyncio.to_thread(_get_json, dashboard, path)

            async def saved_options():
                return (await api('/api/tool-defaults?tool=ffuf'))['options']

            async def saved_has(key, value):
                return (await saved_options()).get(key) == value

            async def options_are(expected):
                return await saved_options() == expected

            async def wait_for(predicate, label, timeout=15):
                deadline = asyncio.get_running_loop().time() + timeout
                last = None
                while asyncio.get_running_loop().time() < deadline:
                    try:
                        value = predicate()
                        if inspect.isawaitable(value):
                            value = await value
                        if value:
                            return value
                        last = value
                    except Exception as error:  # noqa: BLE001 - keep polling browser state
                        last = error
                    await asyncio.sleep(.1)
                raise AssertionError(f'timed out waiting for {label}: {last!r}')

            from playwright.async_api import async_playwright
            async with async_playwright() as playwright:
                browser = await playwright.chromium.launch(args=['--no-sandbox'])
                try:
                    page = await browser.new_page()
                    page_errors = []
                    page.on('pageerror', lambda error: page_errors.append(str(error)))

                    async def open_ffuf():
                        await page.locator('button.nav-item[data-nav="tools"]').click()
                        await wait_for(lambda: page.locator('#tool-launch-open').is_visible(),
                                       'tools toolbar')
                        await page.locator('#tool-launch-open').click()
                        await page.locator('#a-tool').fill('ffuf')
                        await page.wait_for_selector('#tool-option-wordlist')

                    await page.goto(dashboard.url, wait_until='domcontentloaded')
                    await page.wait_for_selector('button.nav-item[data-nav="tools"]')
                    await open_ffuf()
                    # All reviewed prefix flags are editable now; no pinned note.
                    async def editable_prefix_default():
                        return await page.locator('#a-native').input_value() == '-json -noninteractive'

                    await wait_for(editable_prefix_default, 'editable prefix default')
                    assert await page.locator('#prefix-managed').is_hidden()

                    async def default_quick_hits_loaded():
                        return await page.locator('#tool-option-wordlist').input_value() == quick_hits

                    # FFUF prefills the bundled quick-hits list. A custom path
                    # can still be saved, but prepare and run stay locked to
                    # the bundled list and one worker.
                    await wait_for(default_quick_hits_loaded, 'default quick-hits wordlist')
                    note = await page.locator('#schema-note').text_content() or ''
                    assert 'Wordlist:' in note and quick_hits in note
                    await page.locator('#tool-option-wordlist').fill(str(words))
                    await page.locator('#tool-option-wordlist').press('Tab')
                    await wait_for(lambda: saved_has('wordlist', saved_wordlist),
                                   'wordlist auto-save')

                    await page.locator('#a-native').fill('-mc 200 -t 2')
                    await page.locator('#tool-default-save').click()
                    await wait_for(lambda: saved_has('prefix_flags', '-mc 200 -t 2'),
                                   'prefix save')
                    saved = await api('/api/tool-defaults?tool=ffuf')
                    assert saved['options']['wordlist'] == saved_wordlist
                    assert saved['default_prefix_flags'] == '-json -noninteractive'
                    assert saved['pinned_prefix_flags'] == ''

                    await page.reload(wait_until='domcontentloaded')
                    await page.wait_for_selector('button.nav-item[data-nav="tools"]')
                    await open_ffuf()
                    await wait_for(lambda: page.locator('#a-native').input_value(),
                                   'saved prefix loaded')
                    assert await page.locator('#a-native').input_value() == '-mc 200 -t 2'
                    assert await page.locator('#tool-option-wordlist').input_value() == saved_wordlist

                    # Edits apply to this prepare without changing the saved
                    # default. FFUF strips the edited -t flag and uses the
                    # bundled wordlist, so the receipt shows -mc 201 and -t 1.
                    await page.locator('#a-native').fill('-mc 201 -t 3')
                    await page.locator('#a-target').fill('https://example.com/')
                    await page.locator('#btn-prepare').click()

                    async def prepared_receipt():
                        raw = await page.locator('#action-result').text_content() or ''
                        if not raw.startswith('prepare\n'):
                            return None
                        try:
                            return json.loads(raw.split('\n', 1)[1])
                        except ValueError:
                            return None

                    receipt = await wait_for(prepared_receipt, 'prepare receipt with edited prefix')
                    assert receipt['options']['wordlist'] == quick_hits
                    assert receipt['options']['threads'] == 1
                    argv = receipt['argv']
                    assert argv[argv.index('-mc') + 1] == '201'
                    assert argv[argv.index('-w') + 1] == quick_hits
                    assert argv[argv.index('-t') + 1] == '1'
                    assert saved_wordlist not in argv
                    assert '-t 3' not in ' '.join(argv)
                    assert (await api('/api/tool-defaults?tool=ffuf'))['options']['prefix_flags'] == '-mc 200 -t 2'

                    # Resetting the editable field to its built-in default
                    # removes the saved prefix but keeps the saved wordlist.
                    await page.locator('#a-native').fill('')
                    await page.locator('#tool-default-save').click()
                    await wait_for(lambda: options_are({'wordlist': saved_wordlist}),
                                   'prefix reset while keeping wordlist')

                    async def default_wordlist_restored():
                        value = await page.locator('#tool-option-wordlist').input_value()
                        return value == quick_hits

                    page.once('dialog', lambda dialog: asyncio.create_task(dialog.accept()))
                    await page.locator('#tool-default-clear').click()
                    await wait_for(lambda: options_are({}), 'clear saved defaults')
                    await wait_for(default_wordlist_restored, 'default quick-hits field restored')
                    note = await page.locator('#schema-note').text_content() or ''
                    assert 'Wordlist:' in note and quick_hits in note
                    assert await page.locator('#prefix-managed').is_hidden()

                    # Clearing the tool keeps no stale pinned note.
                    await page.locator('#a-tool').fill('')
                    await page.locator('#a-tool').dispatch_event('change')
                    await wait_for(lambda: page.locator('#prefix-managed').is_hidden(),
                                   'pinned note hidden')
                    assert not page_errors, page_errors
                finally:
                    await browser.close()
        finally:
            if dashboard is not None:
                dashboard.stop()
            daemon.cancel()
            await asyncio.gather(daemon, return_exceptions=True)

    asyncio.run(scenario())
