import json

import pytest

from warden.core import Rejected
from warden.workflow_bindings import WorkflowBindingStore


def test_private_binding_lifecycle_is_atomic_and_target_free(tmp_path):
    store = WorkflowBindingStore(tmp_path / 'warden')
    assert store.list() == [] and store.get('acme') is None
    record = store.save('acme', 'haddix-deep-recon', 'continuous', 86400)
    assert record == {'profile': 'acme', 'preset': 'haddix-deep-recon',
                      'mode': 'continuous', 'interval': 86400}
    assert store.get('acme') == record
    assert store.list() == [record]
    assert store.path.stat().st_mode & 0o077 == 0
    assert not hasattr(record, 'target')
    reopened = WorkflowBindingStore(tmp_path / 'warden')
    assert reopened.get('acme') == record
    assert reopened.save('acme', 'quick-urls-inject')['mode'] == 'oneshot'
    assert reopened.remove('acme') == {'profile': 'acme', 'removed': True}
    assert reopened.get('acme') is None


def test_binding_rejects_invalid_profiles_presets_modes_and_intervals(tmp_path):
    store = WorkflowBindingStore(tmp_path / 'warden')
    for profile in ('', '../escape', 'name with space', 'x' * 33):
        with pytest.raises(Rejected):
            store.save(profile, 'workflow')
    for preset in ('', '../escape', 'bad name'):
        with pytest.raises(Rejected):
            store.save('acme', preset)
    with pytest.raises(Rejected, match='mode'):
        store.save('acme', 'workflow', 'always')
    for interval in (0, -5, True):
        with pytest.raises(Rejected, match='interval'):
            store.save('acme', 'workflow', 'oneshot', interval)
    assert store.save('acme', 'workflow', 'oneshot', 59)['interval'] == 59
    assert store.save('acme', 'workflow', 'oneshot', 86401)['interval'] == 86401
    store.remove('acme')
    with pytest.raises(Rejected, match='unknown'):
        store.remove('acme')


def test_corrupt_or_unowned_binding_file_is_rejected(tmp_path):
    root = tmp_path / 'warden'
    store = WorkflowBindingStore(root)
    root.mkdir(mode=0o700)
    store.path.write_text('{broken', encoding='utf-8')
    store.path.chmod(0o600)
    with pytest.raises(Rejected, match='invalid workflow bindings'):
        store.list()
    store.path.write_text(json.dumps({'version': 1, 'bindings': {'acme': {'preset': 'x'}}}),
                          encoding='utf-8')
    store.path.chmod(0o600)
    with pytest.raises(Rejected):
        store.list()
