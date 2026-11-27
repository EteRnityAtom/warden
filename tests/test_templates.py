import tempfile
from pathlib import Path

import pytest

from warden.config.templates import stage_http_templates
from warden.core import Rejected

HTTP = 'id: local\ninfo: {name: local, severity: info}\nhttp:\n  - method: GET\n    path: ["{{BaseURL}}/public"]\n'


def test_http_bundle_is_a_private_immutable_snapshot(tmp_path):
    source = tmp_path / "templates"
    source.mkdir()
    template = source / "local.yaml"
    template.write_text(HTTP)
    (source / "payload.txt").write_text("public\n")
    temporary, staged = stage_http_templates(str(source))
    destination = Path(staged)
    try:
        template.write_text("code: dangerous")
        assert (destination / "local.yaml").read_text() == HTTP
        assert (destination / "payload.txt").read_text() == "public\n"
        assert destination.stat().st_mode & 0o077 == 0
        assert (destination / "local.yaml").stat().st_mode & 0o077 == 0
    finally:
        temporary.cleanup()
    assert not destination.exists()


@pytest.mark.parametrize("extra", ["code: []", "dns: []", "tcp: []", "flow: http(1)",
                                   "javascript: []", "headless: []"])
def test_other_protocols_and_flows_are_rejected_without_leaking_staging(tmp_path, monkeypatch, extra):
    original = tempfile.TemporaryDirectory
    created = []

    def track(*args, **kwargs):
        result = original(*args, **kwargs)
        created.append(Path(result.name))
        return result

    monkeypatch.setattr("warden.config.templates.tempfile.TemporaryDirectory", track)
    source = tmp_path / "mixed.yaml"
    source.write_text(HTTP + extra + "\n")
    with pytest.raises(Rejected, match="HTTP-only"):
        stage_http_templates(str(source))
    assert created and all(not path.exists() for path in created)


def test_template_bundle_symlink_is_rejected(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    target = tmp_path / "outside.yaml"
    target.write_text(HTTP)
    (source / "linked.yaml").symlink_to(target)
    with pytest.raises(Rejected, match="symlink"):
        stage_http_templates(str(source))
