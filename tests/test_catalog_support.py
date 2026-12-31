"""Catalog support metadata and readiness coverage for the 40 non-adapter tools."""

from warden.adapters.registry import get, names
from warden.catalog import GROUPS, PENDING_TOOLS, all_tools, inventory
from warden.core import Controller, Scope
from warden.planning import readiness, readiness_tools
from warden.source_jobs import TOOLS as SOURCE_TOOLS


def _pending_names():
    from warden.core import TOOLS

    return [name for name in all_tools()
            if get(name) is None and name not in TOOLS and name not in SOURCE_TOOLS
            and name not in {"bbot", "trickest-cli"}]


def test_catalog_has_exactly_the_40_metadata_entries():
    pending = set(_pending_names())
    assert pending == set(PENDING_TOOLS)
    assert len(pending) == 40
    assert set(all_tools()) == {name for names in GROUPS.values() for name in names}
    for name, entry in PENDING_TOOLS.items():
        assert entry["purpose"].strip(), name
        assert entry["role"] in {"helper", "ingest-only", "unsupported"}, name
        assert entry["safety"].strip() and entry["reason"].strip(), name
        assert isinstance(entry["dependencies"], list), name
        assert entry["role"] != "executable"
    for name in ("prowler", "scout"):
        assert PENDING_TOOLS[name]["role"] == "ingest-only"
    for name in ("anew", "gf", "qsreplace", "unfurl", "uro", "proxychains4", "massdns"):
        assert PENDING_TOOLS[name]["role"] == "helper"
    for name in ("gowitness", "nosqlmap", "tplmap", "pacu", "400ok"):
        assert PENDING_TOOLS[name]["role"] == "unsupported"


def test_inventory_rows_mark_non_adapter_tools_honestly(monkeypatch):
    monkeypatch.setattr("warden.adapters.registry.compatibility", lambda *_args, **_kwargs: [])
    rows = {row["name"]: row for row in inventory()}
    assert len(rows) >= 113
    assert {row["adapter"] for row in rows.values()} <= {"implemented", "not_applicable"}
    assert not any(row["adapter"] == "pending" for row in rows.values())
    for name, entry in PENDING_TOOLS.items():
        row = rows[name]
        assert row["adapter"] == "not_applicable", name
        assert row["role"] == entry["role"] and row["support_mode"] == entry["role"], name
        assert row["launchable"] is False, name
        assert row["intentionally_unsupported"] is True, name
        assert row["purpose"] == entry["purpose"], name
        assert row["unsupported_reason"] == entry["reason"], name
        assert row["dependencies"] == entry["dependencies"], name
        assert row["safety"] == entry["safety"], name
        assert row["job_kind"] is None, name
    for name in ("httpx", "sqlmap", "gitleaks", "bbot", "trickest-cli"):
        row = rows[name]
        assert row["adapter"] == "implemented", name
        assert row["role"] == "executable", name
        assert row["launchable"] is True, name
        assert row["purpose"], name


def test_readiness_roster_lists_trickest_once_without_alias_duplicate():
    roster = readiness_tools()
    assert len(roster) == len(set(roster))
    assert 'trickest-cli' in roster
    assert 'trickest' not in roster
    assert set(roster) == set(all_tools()) | set(names())


def test_readiness_covers_every_catalog_tool_with_unready_reasons():
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    roster = set(readiness_tools())
    assert set(all_tools()) <= roster
    for name in ("anew", "gowitness", "nosqlmap", "prowler", "proxychains4", "pacu"):
        card = readiness(controller, name)
        entry = PENDING_TOOLS[name]
        assert card["ready"] is False, name
        assert card["intentionally_unsupported"] is True, name
        assert card["support_role"] == entry["role"], name
        assert card["purpose"] == entry["purpose"], name
        assert card["safety"] == entry["safety"], name
        assert card["dependencies"] == entry["dependencies"], name
        assert card["launch_command"] is None, name
        assert any(entry["reason"] in reason for reason in card["reasons"]), name
        assert card["traffic"]["mode"] == entry["role"], name
        assert card["traffic"]["http_requests_measured"] is False, name
