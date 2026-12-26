import json

import pytest

from warden.core import Controller, Rejected, Scope
from warden.ingest import load_resource_scope, normalize


@pytest.mark.parametrize("rule", ["arn:aws:s3:::*", "arn:aws:iam::123456789012:*", "arn::*", "*"])
def test_resource_wildcards_need_an_explicit_resource_prefix(tmp_path, rule):
    with pytest.raises(Rejected):
        load_resource_scope(resource_scope(tmp_path, rule))


def test_resource_prefix_is_case_sensitive_and_narrow(tmp_path):
    scope = load_resource_scope(resource_scope(tmp_path, "arn:aws:s3:::EngagementBucket/*"))
    assert scope.allows("arn:aws:s3:::EngagementBucket/object")
    assert not scope.allows("arn:aws:s3:::engagementbucket/object")
    assert not scope.allows("arn:aws:s3:::OtherBucket/object")


def test_current_prowler_native_and_ocsf_resource_shapes(tmp_path):
    report = tmp_path / "prowler.json"
    report.write_text(json.dumps([
        {"status": "FAIL", "metadata": {"CheckID": "s3_public", "Severity": "high"},
         "resource_uid": "arn:aws:s3:::BucketA"},
        {"status_code": "FAIL", "status": "New", "finding_info": {"uid": "check-uid"},
         "resources": [{"uid": "arn:aws:s3:::BucketB"}, {"uid": "arn:aws:s3:::Outside"}],
         "severity": "High"},
        {"Status": "FAIL", "CheckID": "old-check", "ResourceId": "legacy-resource"}]))
    controller = Controller(Scope(["127.0.0.1"]), True)
    result = controller.ingest(str(report), resource_scope=resource_scope(
        tmp_path, "arn:aws:s3:::BucketA", "arn:aws:s3:::BucketB", "legacy-resource"))
    assert result["added"] == 3
    assert result["dropped"] == 1
    assert controller.candidates[0]["evidence"]["check"] == "s3_public"
    assert controller.candidates[1]["evidence"]["check"] == "check-uid"
    assert all(row["evidence"]["resource_scope_sha256"] for row in controller.candidates)


def test_failed_prowler_record_without_identity_is_rejected(tmp_path):
    report = tmp_path / "prowler.json"
    report.write_text('[{"status_code": "FAIL"}]')
    with pytest.raises(Rejected, match="resource identifier"):
        Controller(Scope(["127.0.0.1"]), True).ingest(str(report))


def resource_scope(tmp_path, *rules):
    path = tmp_path / "resources.txt"
    path.write_text("\n".join(rules))
    return str(path)


def test_ingest_prowler_failures(tmp_path):
    report = tmp_path / "prowler.json"
    report.write_text(json.dumps([
        {"status_code": "PASS", "check_id": "S3_ENCRYPTED", "resource_arn": "arn:ok"},
        {"status_code": "FAIL", "check_id": "S3_PUBLIC", "resource_arn": "arn:bad",
         "severity": "high", "region": "us-east-1"},
    ]), encoding="utf-8")
    controller = Controller(Scope(["127.0.0.1"]), True)
    result = controller.ingest(str(report), resource_scope=resource_scope(tmp_path, "arn:bad"))
    assert result["format"] == "prowler"
    assert result["findings"] == 1
    assert result["added"] == 1
    assert len(controller.candidates) == 1
    row = controller.candidates[0]
    assert row["kind"] == "finding_candidate"
    assert row["tool"] == "ingest:prowler"
    assert row["value"] == "arn:bad"
    assert row["evidence"]["check"] == "S3_PUBLIC"
    assert row["evidence"]["severity"] == "high"


def test_ingest_scoutsuite_flagged(tmp_path):
    report = tmp_path / "scoutsuite.json"
    report.write_text(json.dumps({
        "services": {
            "s3": {
                "findings": {
                    "bucket-public": {
                        "flagged_items": 2,
                        "level": "danger",
                        "items": ["bucket-a", "bucket-b"],
                    },
                    "bucket-private": {"flagged_items": 0, "items": ["bucket-c"]},
                }
            }
        }
    }), encoding="utf-8")
    controller = Controller(Scope(["127.0.0.1"]), True)
    result = controller.ingest(str(report), fmt="scoutsuite",
                               resource_scope=resource_scope(tmp_path, "bucket-a", "bucket-b"))
    assert result["format"] == "scoutsuite"
    assert result["added"] == 2
    values = {c["value"] for c in controller.candidates}
    assert values == {"bucket-a", "bucket-b"}


def test_ingest_scoutsuite_truncates_and_skips_bad_string_items():
    long_value = "r" * 5000
    rows = normalize({"services": {"s3": {"findings": {"check": {
        "flagged_items": 3,
        "level": "danger",
        "items": [long_value, "", {"bucket": "b"}],
    }}}}}, "scoutsuite")
    assert [row["value"] for row in rows] == ["r" * 4096, '{"bucket": "b"}']


def test_ingest_rejects_unknown_format(tmp_path):
    report = tmp_path / "other.json"
    report.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    controller = Controller(Scope(["127.0.0.1"]), True)
    try:
        controller.ingest(str(report))
    except Rejected as exc:
        assert "detect" in str(exc) or "format" in str(exc)
    else:
        raise AssertionError("unknown report format should be rejected")


def test_import_scope_and_cap_drops_have_job_counters_and_events(tmp_path):
    report = tmp_path / "findings.json"
    report.write_text(json.dumps([
        {"StatusCode": "FAIL", "ResourceArn": value, "CheckID": value}
        for value in ("arn:allowed-a", "arn:allowed-b", "arn:outside")]))
    controller = Controller(Scope(["127.0.0.1"]), True, max_candidates=1)
    result = controller.ingest(str(report), resource_scope=resource_scope(
        tmp_path, "arn:allowed-a", "arn:allowed-b"))
    assert [row["value"] for row in controller.candidates] == ["arn:allowed-a"]
    assert result["dropped"] == 2
    assert controller.dropped == controller.jobs[result["job"]].dropped == 2
    assert sum(event["kind"] == "candidate_dropped" for event in controller.events) == 2
    assert controller.candidates[0]["evidence"]["source_sha256"]
    assert controller.candidates[0]["evidence"]["record_sha256"]


def test_cloud_resources_are_not_authorized_by_a_dns_scope(tmp_path):
    report = tmp_path / "findings.json"
    report.write_text('[{"StatusCode":"FAIL","ResourceArn":"arn:outside"}]')
    controller = Controller(Scope(["example.com"]), True)
    assert controller.ingest(str(report))["added"] == 0
    assert controller.dropped == 1
