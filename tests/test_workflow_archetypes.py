import asyncio

from warden.core import Controller, Job, Scope
from warden.pipelines import validate
from warden.presets import PresetStore
from warden.triage import BUCKETS, triage
from warden.workflow_archetypes import list_archetypes


def _validated(archetype):
    spec = dict(archetype["pipeline"])
    spec["target"] = "https://lab.invalid/"
    controller = Controller(Scope(["lab.invalid"]), True, native_mode=True)
    try:
        return validate(controller, spec, check_tools=False)
    finally:
        asyncio.run(controller.close())


def test_archetypes_ship_with_a_job_budget_and_bounded_expansion_stages():
    # Every other stage stays uncapped for the builder to bound. Expansion and
    # DNS keep a cap: 127 seeds became ~74k permutations and every one of them
    # became a DNS job, which exhausted the candidate buffer and the run budget.
    # Deep recon carries a larger budget because its per-host stages alone cost
    # ~900 jobs on a 105-endpoint probe, which starved every validator at 1000.
    for archetype in list_archetypes():
        pipeline = archetype["pipeline"]
        expected = 4000 if archetype["id"] == "haddix-deep-recon" else 1000
        assert pipeline["max_jobs"] == expected and pipeline["max_targets"] == 0
        capped = {node["id"] for node in _validated(archetype)["nodes"]
                  if "max_targets" in node}
        # Archive, parameter and every per-host stage ship capped: each
        # launches one job per input, and they now read the probe's live
        # endpoints rather than a handful of seeds. The validators keep the
        # caps written for them (one job per matched URL), so a preset-level
        # max_targets cannot strip the only bound on their fan-out.
        assert capped <= {"permutations", "dns", "preparams", "params", "passive",
                          "deepjs", "dirs", "tls", "crawl", "waf", "graphql",
                          "urlfinder", "ports", "tech", "triage",
                          "bucket-idor", "sqli", "xss", "ssti", "cmdi",
                          "crlf"}, archetype["id"]


def test_archetype_catalog_has_the_four_profile_workflow_shapes():
    archetypes = list_archetypes()
    assert [item["id"] for item in archetypes] == [
        "haddix-deep-recon", "haddix-app-deep-dive", "quick-urls-inject",
        "continuous-asset-monitor",
    ]
    assert [item["mode"] for item in archetypes] == ["oneshot", "oneshot", "oneshot", "continuous"]
    assert archetypes[3]["interval"] == 86400
    # Callers can edit a loaded template without mutating the catalog.
    archetypes[0]["pipeline"]["nodes"].clear()
    assert list_archetypes()[0]["pipeline"]["nodes"]


def test_every_archetype_archive_stage_has_a_bounded_configuration():
    nodes = [node for archetype in list_archetypes()
             for node in _validated(archetype)["nodes"]]
    gau_nodes = [node for node in nodes if node["tool"] == "gau"]
    assert gau_nodes
    assert all(node["options"].get("providers") == "wayback,commoncrawl,otx,urlscan"
               for node in gau_nodes)
    # Deep recon uses waymore: gau's four lanes exit 0 with zero rows on a live
    # target, so its archive stage would stay empty there.
    waymore_nodes = [node for node in nodes if node["tool"] == "waymore"]
    assert len(waymore_nodes) == 1


def test_archive_stages_consume_live_endpoints_instead_of_raw_seeds():
    # gau/urlfinder were wired to the seed nodes, so the ~99% NXDOMAIN
    # permutation set became thousands of archive jobs for dead hosts.
    checked = _validated(list_archetypes()[0])
    for identity in ("passive", "urlfinder"):
        node = next(item for item in checked["nodes"] if item["id"] == identity)
        assert node["input"]["from"] == ["probe"], identity
        assert node["input"]["kind"] == "endpoint", identity
        assert node["input"]["transform"] == "host", identity
    continuous = _validated(list_archetypes()[3])
    passive = next(item for item in continuous["nodes"] if item["id"] == "passive")
    assert passive["input"] == {"from": ["probe"], "kind": "endpoint", "transform": "host"}


def test_every_archetype_has_exactly_one_phase_for_each_stage():
    for archetype in list_archetypes():
        checked = _validated(archetype)
        phase_ids = [node_id for phase in archetype["phases"] for node_id in phase["nodes"]]
        assert len(phase_ids) == len(set(phase_ids)), archetype["id"]
        assert set(phase_ids) == {node["id"] for node in checked["nodes"]}, archetype["id"]


def test_deep_recon_covers_the_broad_haddix_recon_surface_and_bucket_handoff():
    archetype = list_archetypes()[0]
    checked = _validated(archetype)
    tools = {node["tool"] for node in checked["nodes"]}
    assert {"asnmap", "subfinder", "dnsx", "naabu", "httpx", "tlsx", "waymore",
            "katana", "deep-crawler", "subjs", "linkfinder",
            "secretfinder", "whatweb", "dirsearch", "crlfuzz",
            "arjun", "url-triage", "sqlmap", "dalfox", "sstimap", "commix"} <= tools
    # The separate waybackurls stage was retired: its v0.1.0 build never checks
    # the HTTP status or a truncated body, so archive.org's 429 returns an empty
    # result and exit 0, and gau already queries Wayback.
    assert "waybackurls" not in tools
    # gau's lanes all exit 0 with zero rows; the archive stage uses waymore.
    passive = next(node for node in checked["nodes"] if node["id"] == "passive")
    assert passive["tool"] == "waymore"
    assert "gau" not in tools
    triage_nodes = {node["id"]: node for node in checked["nodes"] if node["tool"] == "url-triage"}
    assert triage_nodes["endpoints"]["options"] == {"unique": "endpoint"}
    assert triage_nodes["triage"]["options"] == {"unique": "param", "params_only": True}
    for bucket in BUCKETS:
        if bucket in {"ssrf", "redirect", "generic"}:
            continue
        assert triage_nodes[f"bucket-{bucket}"]["options"]["bucket"] == bucket
        assert triage_nodes[f"bucket-{bucket}"]["input"]["from"] == ["triage"]
    # The generated DAG is explicit about the parameter-only handoff.
    assert any(node["tool"] == "sqlmap" and node["input"].get("params_only")
               for node in checked["nodes"])
    assert "SSRF" in " ".join(archetype["notes"])
    probe = next(node for node in checked["nodes"] if node["id"] == "probe")
    # The alive gate runs the wide probe without -pa: the all-IP dialing only
    # duplicated the same URLs at twice the stage cost (measured 239 s vs
    # 122 s over five hosts), while -ports still contributes :8080/:8443.
    assert probe["options"]["gate_probe"] is True
    assert "haddix_preset" not in probe["options"]
    assert probe["options"]["body_hash"] is True
    tls = next(node for node in checked["nodes"] if node["id"] == "tls")
    assert tls["output"] == "asset"
    # arjun aborts on a base URL that answers 4xx/5xx, and archive/crawl URLs
    # carry no status, so a bounded HTTP probe stamps one for every input the
    # params stage can draw: it ranks like the params stage and is capped wider
    # so dropping the 4xx answers still fills the 300-target stage.
    nodes = {node["id"]: node for node in checked["nodes"]}
    preparams = nodes["preparams"]
    assert preparams["tool"] == "httpx"
    assert preparams["input"] == {"from": ["endpoints"], "kind": "endpoint",
                                  "transform": "url"}
    assert preparams["max_targets"] == 400
    assert preparams["options"]["rank_params"] is True
    assert nodes["params"]["input"] == {"from": ["preparams", "endpoints"],
                                        "kind": "endpoint", "transform": "url"}
    assert nodes["params"]["max_targets"] == 300
    # Triage keeps a cap the way the continuous monitor's does, but one large
    # enough for the thirteen buckets behind it: at 200, ssti/cmdi/crlf/
    # traversal/xxe got no URLs at all from the 627 parameter URLs available.
    assert nodes["triage"]["max_targets"] == 500
    # The validators carry their caps on the nodes, so the run-time repair table
    # is not the only thing standing between a bucket and one job per URL.
    for validator, cap in (("sqli", 5), ("xss", 20), ("ssti", 5),
                           ("cmdi", 5), ("crlf", 10)):
        assert nodes[validator]["max_targets"] == cap, validator
    # A hanging validator fails inside the run: one sstimap job ran past 1,100 s
    # against the run's 3,600 s wall clock, and commix once produced nothing
    # for 666 s. Both carry the same 10-minute ceiling and 5-minute stall bound.
    for validator in ("ssti", "cmdi"):
        assert nodes[validator]["options"] == {"timeout": 600,
                                               "stall_timeout": 300}, validator


def test_only_hosts_that_answer_200_to_500_feed_the_deep_recon_stages():
    checked = _validated(list_archetypes()[0])
    nodes = {node["id"]: node for node in checked["nodes"]}
    assert nodes["probe"]["options"]["match_codes"] == "200-500"
    # The port scan and the deep crawl sit behind the probe gate: an
    # unresolvable host now costs one probe and launches nothing else.
    assert nodes["ports"]["input"] == {"from": ["probe"], "kind": "endpoint",
                                       "transform": "host"}
    assert nodes["deepjs"]["input"] == {"from": ["probe"], "kind": "endpoint",
                                        "transform": "url"}
    for identity in ("tls", "passive", "urlfinder", "crawl", "waf", "graphql", "dirs"):
        assert nodes[identity]["input"]["from"] == ["probe"], identity
    # Each of these launches one job per input, so their written caps must
    # survive into the shipped preset instead of being stripped.
    assert {identity: nodes[identity]["max_targets"] for identity in
            ("tls", "crawl", "waf", "graphql", "urlfinder", "ports",
             "dirs", "deepjs")} == {
                "tls": 50, "crawl": 100, "waf": 10, "graphql": 10,
                "urlfinder": 100, "ports": 20, "dirs": 20, "deepjs": 1}


def test_alive_gates_run_the_gate_probe_and_preparams_keeps_the_wide_preset():
    # -pa emitted only per-IP duplicates of URLs the probe already had, and on
    # the alive gate it provoked the stall retries that cost minutes (627.5 s
    # against 87.8 s on the same host set). The parameter pre-probe keeps the
    # wide preset: dropping -pa there measured no saving at all (781.5 s for
    # its 400 jobs against 542.9 s and 798.5 s on earlier ticks).
    gates = {"haddix-deep-recon", "haddix-app-deep-dive", "continuous-asset-monitor"}
    for archetype in list_archetypes():
        nodes = {node["id"]: node for node in _validated(archetype)["nodes"]}
        if archetype["id"] in gates:
            options = nodes["probe"]["options"]
            assert options.get("gate_probe") is True, archetype["id"]
            assert "haddix_preset" not in options, archetype["id"]
    preparams = {node["id"]: node
                 for node in _validated(list_archetypes()[0])["nodes"]}["preparams"]
    assert preparams["options"]["haddix_preset"] is True
    assert "gate_probe" not in preparams["options"]


def test_app_deep_dive_is_a_single_application_workflow_with_js_and_manual_queues():
    archetype = list_archetypes()[1]
    checked = _validated(archetype)
    tools = {node["tool"] for node in checked["nodes"]}
    assert not {"asnmap", "subfinder", "amass", "assetfinder", "permutations"} & tools
    assert {"httpx", "tlsx", "whatweb", "wafw00f", "graphw00f", "katana",
            "deep-crawler", "subjs", "linkfinder", "secretfinder", "dirsearch",
            "arjun", "url-triage", "dalfox", "sqlmap", "sstimap", "commix",
            "crlfuzz"} <= tools
    triage = next(node for node in checked["nodes"] if node["id"] == "triage")
    assert triage["options"] == {"unique": "param", "params_only": True}
    for node in checked["nodes"]:
        if node["id"].startswith("bucket-"):
            # Static assets and image-optimizer routes carry transform
            # parameters, not inputs; a validator pointed at one wasted 3,600 s.
            assert node["options"]["exclude_static"] is True, node["id"]
    for bucket in ("idor", "ssrf", "redirect", "generic"):
        node = next(node for node in checked["nodes"] if node["id"] == "bucket-" + bucket)
        assert node["options"]["params_only"] is True
    assert any(node["tool"] == "secretfinder" and node["output"] == "finding_candidate"
               for node in checked["nodes"])
    # Every params stage reads a probed input, never a raw crawl result.
    nodes = {node["id"]: node for node in checked["nodes"]}
    assert nodes["params"]["input"]["from"] == ["preparams"]
    # The application workflow applies the same 200-500 alive gate.
    assert nodes["probe"]["options"]["match_codes"] == "200-500"
    assert nodes["preparams"]["tool"] == "httpx"
    phase_ids = {node_id for phase in archetype["phases"] for node_id in phase["nodes"]}
    assert phase_ids == {node["id"] for node in checked["nodes"]}


def test_application_archetype_can_be_saved_as_a_private_workflow_preset(tmp_path):
    archetype = list_archetypes()[1]
    store = PresetStore(tmp_path / "presets")
    spec = dict(archetype["pipeline"])
    spec["target"] = "https://lab.invalid/"
    saved = store.save("haddix-app-deep-dive", spec)
    assert saved["name"] == "haddix-app-deep-dive"
    assert len(store.get("haddix-app-deep-dive")["nodes"]) == len(spec["nodes"])


def test_quick_archetype_is_a_small_url_and_injection_chain():
    checked = _validated(list_archetypes()[2])
    tools = [node["tool"] for node in checked["nodes"]]
    assert "subfinder" not in tools
    assert "asnmap" not in tools
    assert {"gau", "katana", "deep-crawler", "arjun", "url-triage", "sqlmap",
            "dalfox", "sstimap", "commix"} <= set(tools)
    nodes = {node["id"]: node for node in checked["nodes"]}
    assert nodes["params"]["input"]["from"] == ["preparams"]


def test_continuous_archetype_is_recon_only_and_has_a_scheduleable_shape():
    checked = _validated(list_archetypes()[3])
    tools = {node["tool"] for node in checked["nodes"]}
    assert {"asnmap", "subfinder", "dnsx", "httpx", "gau", "katana", "deep-crawler", "url-triage"} <= tools
    assert not ({"sqlmap", "dalfox", "sstimap", "commix"} & tools)
    assert checked["nodes"][-1]["options"]["params_only"] is True


def test_continuous_probe_applies_the_same_200_to_500_alive_gate():
    checked = _validated(list_archetypes()[3])
    nodes = {node["id"]: node for node in checked["nodes"]}
    assert nodes["probe"]["tool"] == "httpx"
    assert nodes["probe"]["options"]["match_codes"] == "200-500"
    # The stages that launch work per observed endpoint read the gated probe,
    # so a scheduled tick on a host that answered nothing launches no crawl
    # and no archive query.
    for identity in ("passive", "crawl"):
        assert nodes[identity]["input"]["from"] == ["probe"], identity
    assert nodes["tech"]["input"]["from"] == ["passive", "crawl", "deepjs"]
    # The deep crawl is fed by the gated probe too, and its cap survives the
    # preset's uncapping pass so a tick launches one crawl, not one per host.
    assert nodes["deepjs"]["input"] == {"from": ["probe"], "kind": "endpoint",
                                        "transform": "url"}
    # The per-host stages keep the caps written on them, as the deep recon
    # template does, so one tick cannot launch one job per live endpoint.
    # Triage keeps its cap for the same reason: uncapped it ranked 15,140
    # inputs on a reviewed tick, far past what the 50-target bucket filter
    # behind it could ever use.
    assert {identity: nodes[identity]["max_targets"] for identity in
            ("passive", "crawl", "tech", "deepjs", "triage",
             "bucket-idor")} == {
                "passive": 100, "crawl": 100, "tech": 30, "deepjs": 1,
                "triage": 100, "bucket-idor": 50}


def test_scheduled_workflow_diff_reports_new_and_removed_candidate_values():
    controller = Controller(Scope(["lab.invalid"]), True, native_mode=True)
    try:
        controller.schedules["scheduled"] = {
            "id": "scheduled", "spec": {"nodes": []}, "_snapshot": {"old.lab.invalid", "same.lab.invalid"},
        }
        controller.runs["run"] = {"job_ids": ["job"], "state": "succeeded", "summary": {}}
        controller.candidates = [
            {"job": "job", "value": "same.lab.invalid"},
            {"job": "job", "value": "new.lab.invalid"},
            {"job": "other", "value": "ignored.lab.invalid"},
        ]
        controller._record_schedule_diff(controller.schedules["scheduled"], "run")
        schedule = controller.schedules["scheduled"]
        assert schedule["last_diff"]["added"] == 1
        assert schedule["last_diff"]["removed"] == 1
        assert schedule["last_diff"]["added_samples"] == ["new.lab.invalid"]
        assert schedule["last_diff"]["removed_samples"] == ["old.lab.invalid"]
        assert schedule["_snapshot"] == {"new.lab.invalid", "same.lab.invalid"}
        assert schedule["last_diff"]["incomplete"] is False
    finally:
        asyncio.run(controller.close())


def test_schedule_diff_compares_a_repeated_url_from_its_observation():
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    try:
        job = Job("job2", "httpx", "https://lab.test/app.js", [])
        job.observed.add("https://lab.test/app.js")
        controller.jobs["job2"] = job
        controller.runs["run"] = {"job_ids": ["job2"], "state": "succeeded", "summary": {}}
        controller.candidates = [{
            "job": "old", "value": "https://lab.test/app.js", "body_hash": "b" * 64,
            "observations": [{"job": "job2"}],
        }]
        schedule = {
            "id": "scheduled", "name": "continuous", "spec": {"nodes": []},
            "_snapshot": {"https://lab.test/app.js"},
            "_hash_snapshot": {"https://lab.test/app.js": {"body_hash": "a" * 64}},
        }
        controller.schedules["scheduled"] = schedule
        controller._record_schedule_diff(schedule, "run")
        assert schedule["last_diff"]["changed"] == 1
        assert schedule["last_diff"]["changed_samples"] == ["https://lab.test/app.js"]
        assert schedule["_hash_snapshot"]["https://lab.test/app.js"]["body_hash"] == "b" * 64
    finally:
        asyncio.run(controller.close())


def test_bucket_filter_keeps_only_parameter_urls_with_matching_signals():
    values = [
        "https://lab.test/item?id=42",
        "https://lab.test/search?q=hello",
        "https://lab.test/fetch?url=https://example.test/",
        "https://lab.test/name?value=ordinary",
        "https://lab.test/plain?unmapped=1",
    ]
    assert triage(values, unique="param", params_only=True)["buckets"] == {
        "sqli": 2, "xss": 3, "ssrf": 1, "redirect": 1, "crlf": 2,
        "nosql": 1, "idor": 1, "cmdi": 2, "generic": 1,
    }
    assert triage(values, unique="param", params_only=True, bucket="sqli")["urls"] == [
        "https://lab.test/item?id=42",
        "https://lab.test/search?q=hello",
    ]
    assert triage(values, unique="param", params_only=True, bucket="idor")["urls"] == [
        "https://lab.test/item?id=42",
    ]
    assert triage(values, unique="param", params_only=True, bucket="all")["output"] == 5


def test_slow_stages_ship_with_a_bounded_process_deadline():
    # A web fingerprint, a GraphQL probe, a directory brute force, an HTTP probe
    # and a command injector used to run on the job default with no bound, so
    # one hung target held the stage and the run with it. A live commix job sat
    # silent for 666 s and left an otherwise finished run partial, and a live
    # probe straggler kept 30 downstream stages waiting.
    bounded = {"probe", "dirs", "waf", "graphql", "cmdi"}
    for archetype in list_archetypes():
        for node in _validated(archetype)["nodes"]:
            if node["id"] not in bounded:
                continue
            options = node.get("options") or {}
            assert options.get("timeout", 0) > 0, (archetype["id"], node["id"])
            assert 0 < options.get("stall_timeout", 0) < options["timeout"], (
                archetype["id"], node["id"])
    nodes = _validated(list_archetypes()[0])["nodes"]
    assert next(node for node in nodes if node["id"] == "probe")["options"]["timeout"] == 900
    # A live graphw00f job was still emitting output when its 300 s cap hit, so
    # the GraphQL probe gets twice the deadline; commix stays tighter because a
    # hung job produced no output at all.
    assert next(node for node in nodes if node["id"] == "graphql")["options"]["timeout"] == 600
    assert next(node for node in nodes if node["id"] == "cmdi")["options"]["timeout"] == 600
    # The JavaScript chain consumes what subjs discovers, so a subjs stage that
    # yields nothing leaves both parsers without a single target.
    for identity in ("jslinks", "secrets"):
        assert next(node for node in nodes if node["id"] == identity)["input"]["from"] == ["scripts"]
