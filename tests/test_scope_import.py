import json

import pytest

from warden.core import Rejected, Scope
from warden.scope_import import import_hackerone_scope, normalize_hackerone


def export_rows():
    return {"data": [
        {"attributes": {"asset_identifier": "https://portal.example.com/login",
                        "asset_type": "URL", "eligible_for_submission": True}},
        {"attributes": {"asset_identifier": "*.app.example.com",
                        "asset_type": "WILDCARD", "eligible_for_submission": True}},
        {"attributes": {"asset_identifier": "10.0.0.7/24",
                        "asset_type": "CIDR", "eligible_for_submission": True}},
        {"attributes": {"asset_identifier": "192.0.2.10",
                        "asset_type": "IP_ADDRESS", "eligible_for_submission": True}},
        {"attributes": {"asset_identifier": "com.example.mobile",
                        "asset_type": "GOOGLE_PLAY_APP_ID", "eligible_for_submission": True}},
        {"attributes": {"asset_identifier": "out.example.com",
                        "asset_type": "DOMAIN", "eligible_for_submission": False}},
    ]}


def test_hackerone_import_writes_only_eligible_supported_scope(tmp_path):
    source = tmp_path / "program.json"
    source.write_text(json.dumps(export_rows()), encoding="utf-8")
    output = tmp_path / "scope.txt"
    result = import_hackerone_scope(source, output)
    lines = output.read_text(encoding="utf-8").splitlines()
    rules = [line for line in lines if line and not line.startswith("#")]
    assert rules == ["portal.example.com", "*.app.example.com", "10.0.0.0/24", "192.0.2.10/32"]
    assert result["rules"] == 4 and result["skipped"] == 2
    assert "out.example.com" not in lines
    scope = Scope(rules)
    assert scope.allows("https://portal.example.com/admin")
    assert scope.allows("api.app.example.com")
    assert not scope.allows("app.example.com")
    assert scope.allows("10.0.0.9")
    assert output.stat().st_mode & 0o077 == 0


def test_hackerone_import_rejects_empty_and_existing_destinations(tmp_path):
    source = tmp_path / "program.json"
    source.write_text(json.dumps({"data": [
        {"attributes": {"asset_identifier": "app.example.com", "asset_type": "DOMAIN",
                        "eligible_for_submission": False}}]}), encoding="utf-8")
    with pytest.raises(Rejected, match="no eligible"):
        import_hackerone_scope(source, tmp_path / "scope.txt")
    source.write_text(json.dumps(export_rows()), encoding="utf-8")
    output = tmp_path / "scope.txt"
    output.write_text("already here\n", encoding="utf-8")
    with pytest.raises(Rejected, match="already exists"):
        import_hackerone_scope(source, output)


def test_scope_normalizer_handles_flat_rows_and_width_limits():
    rules, skipped = normalize_hackerone([
        {"asset_identifier": "*.example.com", "asset_type": "WILDCARD"},
        {"asset_identifier": "*", "asset_type": "WILDCARD"},
        {"asset_identifier": "https://example.com/path", "asset_type": "URL"},
        {"asset_identifier": "bare-app-id"},
        {"asset_identifier": "still.example.com", "asset_type": "UNKNOWN_TYPE"},
        {"asset_identifier": "string-false.example.com", "asset_type": "DOMAIN",
         "eligible_for_submission": "false"},
    ])
    assert rules == ["*.example.com", "example.com"] and skipped == 4


def test_scope_normalizer_skips_malformed_rows_instead_of_aborting():
    rules, skipped = normalize_hackerone([
        {"asset_identifier": "..", "asset_type": ""},
        {"asset_identifier": "example.com:443", "asset_type": ""},
        {"asset_identifier": "user@example.com", "asset_type": ""},
        {"asset_identifier": "foo..bar", "asset_type": "DOMAIN"},
        {"asset_identifier": "https://", "asset_type": "URL"},
        {"asset_identifier": "good.example.com", "asset_type": ""},
    ])
    assert rules == ["good.example.com"] and skipped == 5
