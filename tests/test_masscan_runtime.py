import asyncio
import hashlib
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from warden.config import masscan
from warden.core import Controller, Job, Rejected, Scope
from warden.install import _probe, resolve


def test_masscan_setup_uses_pinned_capture_fix_instead_of_accepting_an_unknown_build():
    with patch('warden.install._binary_path', return_value=None):
        plan = resolve('masscan')
    assert plan['method'] == 'masscan-native'
    assert masscan.SOURCE_COMMIT in plan['source']
    for output, expected in [('Masscan version 1.3.2', 'incompatible'),
                             ('Masscan version 1.3.2-' + masscan.BUILD_VERSION, 'ready')]:
        with (patch('warden.install._binary_path', return_value='/fixture/masscan'),
              patch('warden.install.subprocess.run', return_value=SimpleNamespace(returncode=1, stdout=output, stderr=''))):
            assert _probe('masscan', 'masscan')['state'] == expected


def test_masscan_source_hash_failure_leaves_all_source_files_untouched(tmp_path):
    source = tmp_path / 'src'
    source.mkdir()
    originals = {}
    expected = {}
    for name in masscan.SOURCE_HASHES:
        content = ('fixture source ' + name).encode()
        (source / name).write_bytes(content)
        originals[name] = content
        expected[name] = hashlib.sha256(content).hexdigest()
    (source / 'masscan-version.h').write_text('modified source')
    originals['masscan-version.h'] = b'modified source'
    with patch.object(masscan, 'SOURCE_HASHES', expected), pytest.raises(Rejected, match='pinned release'):
        masscan.patch_source(tmp_path)
    assert all((source / name).read_bytes() == content for name, content in originals.items())


def test_scan_cannot_fall_back_to_an_unreviewed_masscan_after_setup_failure():
    async def scenario():
        controller = Controller(Scope(['127.0.0.1']), True)
        job = Job('fixture', 'masscan', '127.0.0.1', ['/usr/bin/true'])
        probe_threads = []

        def incompatible(*_args):
            probe_threads.append(threading.get_ident())
            return {'state': 'incompatible'}

        with (patch('warden.install._probe', side_effect=incompatible),
              patch('warden.core.asyncio.create_subprocess_exec', new_callable=AsyncMock) as spawn,
              pytest.raises(FileNotFoundError, match='run setup')):
            await controller._run_once(job, 1)
        spawn.assert_not_called()
        assert probe_threads and probe_threads[0] != threading.get_ident()
        await controller.close()
    asyncio.run(scenario())


@pytest.mark.parametrize('failure', ['commit', 'build'])
def test_failed_masscan_rebuild_preserves_previous_managed_binary(tmp_path, failure):
    binary_root = tmp_path / 'bin'
    binary_root.mkdir()
    binary = binary_root / 'masscan'
    binary.write_bytes(b'previous managed binary')

    def command(argv, **_kwargs):
        if argv[0] == 'git':
            Path(argv[-1]).mkdir()
        elif argv[0] == 'make':
            raise Rejected('build failed')

    commit = 'incorrect commit' if failure == 'commit' else masscan.SOURCE_COMMIT
    with (patch('warden.bootstrap._private_root', return_value=tmp_path),
          patch('warden.bootstrap._command', side_effect=command),
          patch('warden.environment.managed_bin', return_value=binary_root),
          patch.object(masscan, 'patch_source'),
          patch('subprocess.run', return_value=SimpleNamespace(returncode=0, stdout=commit, stderr='')),
          pytest.raises(Rejected, match='pinned commit|build failed')):
        masscan.install()
    assert binary.read_bytes() == b'previous managed binary'
