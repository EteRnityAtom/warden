import asyncio
import inspect
import json
import os
from urllib.request import Request, urlopen

import pytest

from warden.daemon import serve
from warden.presets import PresetStore
from warden.web import Dashboard
from warden.workspaces import WorkspaceManager


def _browser_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(args=["--no-sandbox"])
            browser.close()
        return True
    except Exception:  # noqa: BLE001 - any launch failure means "no browser here"
        return False


def _get_json(dashboard, path):
    request = Request(f'http://127.0.0.1:{dashboard.port}{path}', headers={
        'Accept': 'application/json', 'X-Warden-Token': dashboard.token})
    with urlopen(request, timeout=20) as response:
        return json.loads(response.read())


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium are required")
def test_web_prefix_and_wordlist_persistence_flow(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    # Windows PATH mounts under /mnt are slow to scan for every readiness row.
    monkeypatch.setenv('PATH', os.pathsep.join(
        entry for entry in os.environ.get('PATH', '').split(os.pathsep)
        if entry and not entry.startswith('/mnt/')))
    words = tmp_path / 'words.txt'
    words.write_text('admin\nlogin\n')
    saved_wordlist = str(words.resolve())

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
                    # Pinned switches are shown as fixed and are not placed in
                    # the editable Prefix flags field.
                    await wait_for(lambda: page.locator('#prefix-managed').is_visible(),
                                   'pinned prefix note')
                    assert await page.locator('#a-native').input_value() == ''
                    assert (await page.locator('#prefix-managed').text_content()
                            == 'Warden-managed flags (not editable): -json -noninteractive')

                    async def schema_note_contains(fragment):
                        return fragment in (await page.locator('#schema-note').text_content() or '')

                    async def wordlist_focused():
                        return await page.evaluate('document.activeElement.id') == 'tool-option-wordlist'

                    await wait_for(lambda: schema_note_contains(
                        'Enter the wordlist file path for ffuf'), 'wordlist prompt')
                    await wait_for(wordlist_focused, 'wordlist focus')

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
                    assert saved['default_prefix_flags'] == ''
                    assert saved['pinned_prefix_flags'] == '-json -noninteractive'

                    await page.reload(wait_until='domcontentloaded')
                    await page.wait_for_selector('button.nav-item[data-nav="tools"]')
                    await open_ffuf()
                    await wait_for(lambda: page.locator('#a-native').input_value(),
                                   'saved prefix loaded')
                    assert await page.locator('#a-native').input_value() == '-mc 200 -t 2'
                    assert await page.locator('#tool-option-wordlist').input_value() == saved_wordlist

                    # Edits apply to this prepare without changing the saved
                    # default. The wordlist also reaches the command.
                    await page.locator('#a-native').fill('-mc 201 -t 3')
                    await page.locator('#a-target').fill('https://example.com/')
                    await page.locator('#btn-prepare').click()

                    async def prepared_with_edited_prefix():
                        result = await page.locator('#action-result').text_content() or ''
                        return ('-mc' in result and '201' in result and '-t' in result
                                and '3' in result and saved_wordlist in result)

                    await wait_for(prepared_with_edited_prefix, 'prepare receipt with edited prefix')
                    assert (await api('/api/tool-defaults?tool=ffuf'))['options']['prefix_flags'] == '-mc 200 -t 2'

                    # Resetting the editable field to its built-in default
                    # removes the saved prefix but keeps the saved wordlist.
                    await page.locator('#a-native').fill('')
                    await page.locator('#tool-default-save').click()
                    await wait_for(lambda: options_are({'wordlist': saved_wordlist}),
                                   'prefix reset while keeping wordlist')
                    assert await page.locator('#a-native').input_value() == ''

                    async def wordlist_is_empty():
                        return await page.locator('#tool-option-wordlist').input_value() == ''

                    page.once('dialog', lambda dialog: asyncio.create_task(dialog.accept()))
                    await page.locator('#tool-default-clear').click()
                    await wait_for(lambda: options_are({}), 'clear saved defaults')
                    await wait_for(wordlist_is_empty, 'cleared wordlist field')
                    assert 'Enter the wordlist file path for ffuf' in (
                        await page.locator('#schema-note').text_content() or '')
                    assert await page.locator('#prefix-managed').is_visible()

                    # Clearing the tool hides the previous tool's pinned note.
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
