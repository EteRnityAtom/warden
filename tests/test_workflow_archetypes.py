import asyncio

from warden.core import Controller, Job, Scope
from warden.pipelines import validate
from warden.presets import PresetStore
from warden.triage import BUCKETS, triage
from warden.workflow_archetypes import (EXPLOITATION_TOOL_ORDER, EXPLOITATION_TOOLS,
                                       exploitation_spec, list_archetypes)


def _validated(archetype):
    spec = dict(archetype["pipeline"])
    spec["target"] = "https://lab.invalid/"
    controller = Controller(Scope(["lab.invalid"]), True, native_mode=True)
    try:
        return validate(controller, spec, check_tools=False)
    finally:
        asyncio.run(controller.close())


def test_archetypes_ship_without_a_job_budget_or_stage_caps():
    # Every archetype is unbounded: there is no run-wide job budget and no
    # hidden per-stage max_targets. The preset or builder can add a stage cap.
    for archetype in list_archetypes():
        pipeline = archetype["pipeline"]
        assert "max_jobs" not in pipeline and pipeline["max_targets"] == 0
        capped = {node["id"] for node in _validated(archetype)["nodes"]
                  if "max_targets" in node}
        assert capped == set(), archetype["id"]
    # Workflows with arjun/x8 rely on them for hidden parameters; the
    # crawler's 3-worker sweep over every endpoint would block them for minutes.
    # continuous-asset-monitor has no arjun/x8 stage, so its crawler keeps the
    # hidden-parameter probe on.
    from warden.adapters import registry

    adapter = registry.get("deep-crawler")
    deep_crawlers = {}
    for archetype in list_archetypes():
        for node in _validated(archetype)["nodes"]:
            if node["tool"] == "deep-crawler":
                deep_crawlers[archetype["id"]] = node
    assert set(deep_crawlers) == {
        "haddix-deep-recon", "haddix-app-deep-dive", "quick-urls-inject",
        "continuous-asset-monitor", "deep-recon-2026"}
    for workflow_id, node in deep_crawlers.items():
        command = adapter.build_cmd(
            "https://lab.invalid/", {"no_params": bool(node["options"].get("no_params"))}, 5)
        if workflow_id == "continuous-asset-monitor":
            assert "--no-params" not in command, workflow_id
        else:
            assert node["options"].get("no_params") is True, workflow_id
            assert "params_discovery" not in node["options"], workflow_id
            assert "--no-params" in command, workflow_id


def test_archetype_catalog_has_the_six_profile_workflow_shapes():
    archetypes = list_archetypes()
    assert [item["id"] for item in archetypes] == [
        "haddix-deep-recon", "haddix-app-deep-dive", "quick-urls-inject",
        "continuous-asset-monitor", "deep-recon-2026", "exploitation-only",
    ]
    assert [item["mode"] for item in archetypes] == [
        "oneshot", "oneshot", "oneshot", "continuous", "oneshot", "oneshot"]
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
    # Deep recon queries every archive source; each provider can be down or
    # return zero rows for one target, so one archive tool is not enough. Each
    # archetype keeps at most one waymore stage.
    waymore_counts = [len([node for node in _validated(archetype)["nodes"]
                           if node["tool"] == "waymore"])
                      for archetype in list_archetypes()]
    assert all(count <= 1 for count in waymore_counts)
    assert sum(waymore_counts) >= 2
    assert len([node for node in nodes if node["tool"] == "gau"]) >= 2
    assert len([node for node in nodes if node["tool"] == "waybackurls"]) >= 1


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
            "gau", "waybackurls", "urlfinder", "katana", "deep-crawler", "gospider",
            "hakrawler", "subjs", "linkfinder",
            "secretfinder", "whatweb", "ffuf",
            "arjun", "url-triage"} <= tools
    assert not (tools & EXPLOITATION_TOOLS), tools & EXPLOITATION_TOOLS
    # FFUF is the only directory brute-force stage in the curated workflows.
    assert sum(node["tool"] in {"ffuf", "dirsearch", "feroxbuster", "gobuster", "wfuzz"}
               for node in checked["nodes"]) == 1
    dirs = next(node for node in checked["nodes"] if node["id"] == "dirs")
    assert dirs["tool"] == "ffuf"
    assert dirs["options"]["wordlist"] == "/usr/share/seclists/Discovery/Web-Content/big.txt"
    for identity, tool in (("passive", "waymore"), ("gau", "gau"),
                           ("waybackurls", "waybackurls"), ("urlfinder", "urlfinder"),
                           ("crawl", "katana"), ("gospider", "gospider"),
                           ("hakrawler", "hakrawler"), ("deepjs", "deep-crawler")):
        node = next(item for item in checked["nodes"] if item["id"] == identity)
        assert node["tool"] == tool, identity
        assert node["input"]["from"] == ["probe"], identity
    deepjs = next(item for item in checked["nodes"] if item["id"] == "deepjs")
    assert deepjs["options"]["max_urls"] == 0 and deepjs["options"]["max_runtime"] == 0
    assert deepjs["options"]["no_passive"] is True
    verify = next(item for item in checked["nodes"] if item["id"] == "verify")
    assert verify["tool"] == "httpx"
    assert verify["options"]["match_codes"] == "200-500"
    assert verify["input"] == {"from": ["endpoints", "params", "params2"],
                             "kind": "endpoint", "transform": "url"}
    params2 = next(item for item in checked["nodes"] if item["id"] == "params2")
    assert params2["tool"] == "x8" and params2["input"] == {
        "from": ["preparams"], "kind": "endpoint", "transform": "url"}
    assert deepjs["options"].get("no_params") is True
    triage_nodes = {node["id"]: node for node in checked["nodes"] if node["tool"] == "url-triage"}
    assert triage_nodes["endpoints"]["options"] == {"unique": "endpoint", "archive_fallback": True}
    assert triage_nodes["triage"]["options"] == {"unique": "param", "params_only": True}
    for bucket in BUCKETS:
        if bucket in {"ssrf", "redirect", "generic"}:
            continue
        assert triage_nodes[f"bucket-{bucket}"]["options"]["bucket"] == bucket
        assert triage_nodes[f"bucket-{bucket}"]["input"]["from"] == ["triage"]
    # Recon archetypes contain review buckets only; exploitation tools live in
    # the separate exploitation-only workflow.
    assert not any(node["tool"] in EXPLOITATION_TOOLS for node in checked["nodes"])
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
    assert "max_targets" not in preparams
    assert preparams["options"]["rank_params"] is True
    assert nodes["params"]["input"] == {"from": ["preparams"],
                                        "kind": "endpoint", "transform": "url"}
    # No stage cap cuts discovered inputs and no run-wide job budget stops them.
    for identity in ("preparams", "params", "triage", "bucket-sqli", "bucket-xss",
                     "bucket-ssti", "bucket-cmdi", "bucket-crlf"):
        assert "max_targets" not in nodes[identity], identity
    # Exploitation stages moved to their own workflow; recon keeps only local
    # review buckets that launch no process.
    for identity in ("sqli", "ghauri", "xss", "kxss", "ssti", "cmdi", "crlf", "exposures"):
        assert identity not in nodes, identity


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
    # Each of these launches one job per probe result; no stage cap cuts hosts.
    for identity in ("tls", "crawl", "waf", "graphql", "urlfinder", "ports",
                     "dirs", "deepjs"):
        assert "max_targets" not in nodes[identity], identity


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
    # The status pre-probe is a lean batched HTTPX probe, not the wide preset
    # that dials alternate ports for every endpoint.
    assert preparams["options"].get("rank_params") is True
    assert preparams["options"]["match_codes"] == "200-500"
    assert "haddix_preset" not in preparams["options"]
    assert "gate_probe" not in preparams["options"]


def test_script_parsers_read_the_scripts_the_crawls_already_found():
    # subjs asks each page for its script tags, and a host that answers 403 to
    # those requests hands it nothing: a deep run on coderabbit.ai ran 30 subjs
    # jobs and produced zero scripts. linkfinder and secretfinder then had no
    # input and ended empty, next to 155 script URLs the crawl had reported.
    archetype = next(item for item in list_archetypes()
                     if item["id"] == "haddix-deep-recon")
    nodes = {node["id"]: node for node in _validated(archetype)["nodes"]}
    for identity in ("jslinks", "secrets"):
        assert nodes[identity]["input"] == {
            "from": ["scripts", "crawl", "deepjs"], "kind": "endpoint",
            "transform": "javascript"}, identity


def test_the_javascript_transform_keeps_script_urls_only():
    from warden.pipelines import is_javascript_url

    assert is_javascript_url("https://app.example.com/main-24fWWkeQ.js")
    assert is_javascript_url("https://example.com/chunk.mjs?v=3")
    assert not is_javascript_url("https://example.com/index.html")
    assert not is_javascript_url("https://example.com/js/app")
    assert not is_javascript_url("")


def test_app_deep_dive_directory_scan_uses_the_probed_origins_only():
    archetype = list_archetypes()[1]
    nodes = {node["id"]: node for node in _validated(archetype)["nodes"]}
    assert nodes["dirs"]["tool"] == "ffuf"
    assert nodes["dirs"]["options"]["wordlist"] == "/usr/share/seclists/Discovery/Web-Content/big.txt"
    assert nodes["dirs"]["input"] == {"from": ["probe"], "kind": "endpoint",
                                      "transform": "url"}


def test_app_deep_dive_is_a_single_application_workflow_with_js_and_manual_queues():
    archetype = list_archetypes()[1]
    checked = _validated(archetype)
    tools = {node["tool"] for node in checked["nodes"]}
    assert not {"asnmap", "subfinder", "amass", "assetfinder", "permutations"} & tools
    assert {"httpx", "tlsx", "whatweb", "wafw00f", "graphw00f", "katana",
            "deep-crawler", "subjs", "linkfinder", "secretfinder", "ffuf",
            "arjun", "url-triage"} <= tools
    assert not (tools & EXPLOITATION_TOOLS), tools & EXPLOITATION_TOOLS
    assert not ({"dirsearch", "feroxbuster", "gobuster", "wfuzz"} & tools)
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
    verify = next(node for node in checked["nodes"] if node["id"] == "verify")
    assert verify["tool"] == "httpx" and verify["input"] == {
        "from": ["endpoints", "params", "params2"],
        "kind": "endpoint", "transform": "url"}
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


def test_research_recon_archetype_adds_the_2026_methodology_stages():
    archetype = next(item for item in list_archetypes() if item["id"] == "deep-recon-2026")
    nodes = {node["id"]: node for node in _validated(archetype)["nodes"]}
    for identity, tool in (("ct", "ctfr"), ("takeover", "subzy"),
                           ("san", "cero"), ("tracking", "tracking-relations"),
                           ("quickdirs", "ffuf"), ("params2", "x8")):
        assert nodes[identity]["tool"] == tool, identity
        assert nodes[identity].get("on_upstream_failure") in {None, "skip", "continue"}
    assert "exposures" not in nodes, "nuclei exploitation belongs to exploitation-only"
    assert nodes["quickdirs"]["options"]["wordlist"] == "@quick-hits"
    assert nodes["dns"]["input"]["from"] == ["subdomains", "amass", "assetfinder",
                                             "ct", "permutations", "permutations2", "github",
                                             "openintel", "dmarc"]
    assert nodes["permutations"]["input"]["from"] == ["subdomains", "assetfinder"]
    assert nodes["permutations"].get("on_upstream_failure") == "skip"
    assert nodes["permutations2"]["tool"] == "dnsgen"
    assert nodes["permutations2"]["input"] == nodes["permutations"]["input"]
    assert nodes["tlsscan"]["tool"] == "sslscan"
    assert nodes["tlsscan"]["output"] == "service"
    assert nodes["githack"]["tool"] == "githack"
    assert nodes["githack"]["output"] == "finding_candidate"
    assert nodes["dns"]["input"].get("include_target") is True
    assert nodes["takeover"]["input"] == {"from": ["dns"], "kind": "asset"}
    assert nodes["san"]["input"] == {"from": ["probe"], "kind": "endpoint",
                                    "transform": "host"}
    assert nodes["tracking"]["input"] == {"from": ["probe"], "kind": "endpoint",
                                         "transform": "url"}
    assert nodes["params2"]["input"] == {"from": ["preparams"], "kind": "endpoint",
                                         "transform": "url"}
    assert nodes["preparams"]["input"] == {
        "from": ["endpoints", "endpoints2", "endpoints3"],
        "kind": "endpoint", "transform": "url"}
    assert nodes["deepjs"]["options"]["no_passive"] is True
    assert nodes["deepjs"]["options"]["no_params"] is True
    assert "params2" in nodes["triage"]["input"]["from"]
    assert nodes["verify"]["input"]["from"] == ["endpoints", "params", "params2"]
    # Every recon archetype excludes exploitation tools; only the dedicated
    # exploitation-only archetype contains them.
    for archetype_item in list_archetypes():
        checked = {node["id"]: node for node in _validated(archetype_item)["nodes"]}
        tools_used = {node["tool"] for node in checked.values()}
        if archetype_item["id"] == "exploitation-only":
            assert tools_used == EXPLOITATION_TOOLS, tools_used
        else:
            assert not (tools_used & EXPLOITATION_TOOLS), (archetype_item["id"], tools_used)
    # deep-recon-2026 keeps full coverage and has no job time limits.
    assert archetype["pipeline"]["max_targets"] == 0
    assert archetype["pipeline"]["timeout"] == 0
    assert "result_limit" not in nodes["permutations"].get("options", {})
    for identity, node in nodes.items():
        assert "max_targets" not in node, identity
        if node["tool"] != "url-triage":
            options = node["options"]
            assert options["timeout"] == 0 and options["stall_timeout"] == 0, identity
            assert options.get("sensitive_approved") is True, identity
    deepjs = nodes["deepjs"]["options"]
    assert deepjs["max_urls"] == 0 and deepjs["max_runtime"] == 0
    assert deepjs["no_params"] is True
    assert "params_discovery" not in deepjs
    assert nodes["ports"]["options"]["top_ports"] == 0
    # Full-port coverage belongs to the dedicated naabu stage (top_ports=0).
    # The httpx alive gate must not scan all 65,535 ports per host.
    assert "ports" not in nodes["probe"]["options"]
    assert nodes["probe"]["options"]["match_codes"] == "200-500"
    assert nodes["waybackurls"]["options"]["include_subdomains"] is True
    assert nodes["dirs"]["options"]["wordlist"].endswith("combined_directories.txt")
    assert "exposures" not in nodes
    assert nodes["crawl"]["options"]["depth"] == 3  # katana keeps a bounded default depth
    for identity in ("gospider", "hakrawler"):
        assert nodes[identity]["options"]["depth"] == 0, identity
    assert nodes["gospider"]["options"]["delay_seconds"] == 0
    phase_ids = {node_id for phase in archetype["phases"] for node_id in phase["nodes"]}
    assert phase_ids == set(nodes)


def test_every_archetype_removes_hidden_rate_and_thread_throttles(tmp_path):
    import asyncio

    from warden.capacity import MAX_RATE_CAP
    from warden.core import Controller, Scope
    from warden.pipelines import launch_options
    from warden.workflow_archetypes import _UNLIMITED_RATE_TOOLS, _UNLIMITED_THREADS_TOOLS

    for archetype in list_archetypes():
        checked = _validated(archetype)
        for node in checked["nodes"]:
            if node["tool"] == "url-triage":
                continue
            options = node["options"]
            assert options["timeout"] == 0 and options["stall_timeout"] == 0, node["id"]
            if node["tool"] in _UNLIMITED_RATE_TOOLS:
                assert options["rate"] == MAX_RATE_CAP, node["id"]
            if node["tool"] in _UNLIMITED_THREADS_TOOLS:
                assert options["threads"] == 100, node["id"]
            if node["tool"] == "dnsx":
                assert options["rate"] == 25 and options["threads"] == 5, node["id"]
            if node["tool"] == "katana":
                assert options["rate"] == 25 and options["threads"] == 10, node["id"]
                assert options["depth"] == 3, node["id"]
            if node["tool"] == "arjun":
                assert options["rate"] == 20 and options["threads"] == 5, node["id"]

    deep = next(item for item in list_archetypes() if item["id"] == "deep-recon-2026")
    nodes = {node["id"]: node for node in _validated(deep)["nodes"]}
    # Heavy stages keep the configured ceiling; resolver/crawler/parameter
    # stages keep conservative connection defaults so one stage cannot
    # saturate the target or resolver.
    assert nodes["quickdirs"]["options"]["rate"] == MAX_RATE_CAP
    assert nodes["quickdirs"]["options"]["threads"] == 100
    assert nodes["params"]["options"]["rate"] == 20
    assert nodes["params"]["options"]["threads"] == 5
    assert nodes["probe"]["options"]["rate"] == MAX_RATE_CAP
    assert nodes["probe"]["options"]["threads"] == 100
    assert nodes["dns"]["options"]["rate"] == 25
    assert nodes["dns"]["options"]["threads"] == 5

    words = tmp_path / "words.txt"
    words.write_text("admin\n")
    controller = Controller(Scope(["lab.invalid", "*.lab.invalid"]), True,
                            parallel=256, rate_cap=MAX_RATE_CAP,
                            host_rate_cap=MAX_RATE_CAP, native_mode=True)
    try:
        ffuf_options = launch_options(dict(nodes["quickdirs"]["options"], wordlist=str(words)))
        _options, command = controller._prepare("ffuf", "https://lab.invalid/", ffuf_options)
        assert command[command.index("-rate") + 1] == str(MAX_RATE_CAP)
        assert command[command.index("-t") + 1] == "100"
        _options, command = controller._prepare("httpx", "https://lab.invalid/",
                                                launch_options(dict(nodes["verify"]["options"])))
        assert command[command.index("-rl") + 1] == str(MAX_RATE_CAP)
        assert command[command.index("-t") + 1] == "100"
        _options, command = controller._prepare("deep-crawler", "https://lab.invalid/",
                                                launch_options(dict(nodes["deepjs"]["options"])))
        assert command[command.index("--rate-limit") + 1] == str(MAX_RATE_CAP)
        assert command[command.index("--concurrency") + 1] == "100"
        assert command[command.index("--max-runtime") + 1] == "0"
        _options, command = controller._prepare("katana", "https://lab.invalid/",
                                                launch_options(dict(nodes["crawl"]["options"])))
        assert command[command.index("-rl") + 1] == "25"
        assert command[command.index("-c") + 1] == "10"
        assert command[command.index("-d") + 1] == "3"
    finally:
        asyncio.run(controller.close())


def test_adapter_defaults_have_no_hidden_rate_thread_or_timeout_throttles(tmp_path):
    from warden.adapters.registry import get
    from warden.capacity import MAX_RATE_CAP
    from warden.core import command_for
    from warden.workflow_archetypes import _UNLIMITED_THREADS_TOOLS

    words = tmp_path / "words.txt"
    words.write_text("admin\n")
    resolvers = tmp_path / "resolvers.txt"
    resolvers.write_text("192.0.2.53\n")
    template = tmp_path / "template.yaml"
    template.write_text("id: local-template\n")
    cap = str(MAX_RATE_CAP)

    def flag(command, name):
        return command[command.index(name) + 1]

    # Core builders: ordinary tools use the configured ceiling, while
    # resolver/crawler tools keep conservative defaults unless overridden.
    ffuf = command_for("ffuf", "https://lab.invalid/", {"wordlist": str(words)}, MAX_RATE_CAP)
    assert flag(ffuf, "-rate") == cap and flag(ffuf, "-t") == "100"
    httpx = command_for("httpx", "https://lab.invalid/", {}, MAX_RATE_CAP)
    assert flag(httpx, "-rl") == cap and flag(httpx, "-t") == "100"
    dnsx = command_for("dnsx", "lab.invalid", {}, MAX_RATE_CAP)
    assert flag(dnsx, "-rl") == "25" and flag(dnsx, "-t") == "5"
    katana = command_for("katana", "https://lab.invalid/", {}, MAX_RATE_CAP)
    assert flag(katana, "-rl") == "25" and flag(katana, "-c") == "10"
    assert flag(katana, "-d") == "3"
    # Explicit operator values still reach the command unchanged.
    dnsx_fast = command_for("dnsx", "lab.invalid", {"rate": 80, "threads": 12}, MAX_RATE_CAP)
    assert flag(dnsx_fast, "-rl") == "80" and flag(dnsx_fast, "-t") == "12"
    nuclei = command_for("nuclei", "https://lab.invalid/", {"templates": str(template)}, MAX_RATE_CAP)
    assert flag(nuclei, "-rl") == cap and flag(nuclei, "-c") == "100"
    naabu = command_for("naabu", "lab.invalid", {}, MAX_RATE_CAP)
    assert flag(naabu, "-rate") == cap and flag(naabu, "-c") == "100"
    subfinder = command_for("subfinder", "lab.invalid", {}, MAX_RATE_CAP)
    assert flag(subfinder, "-rl") == cap
    whatweb = command_for("whatweb", "https://lab.invalid/", {}, MAX_RATE_CAP)
    assert "--max-threads=100" in whatweb and "--aggression=3" in whatweb
    heavy = command_for("whatweb", "https://lab.invalid/", {"aggression": "4"}, MAX_RATE_CAP)
    assert "--aggression=4" in heavy
    gau = command_for("gau", "lab.invalid", {}, MAX_RATE_CAP)
    assert flag(gau, "--threads") == "100"

    # Adapter defaults: no injected 1/5-worker, rate-1 or timeout cap.
    cases = [
        ("deep-crawler", "https://lab.invalid/", {}, "--rate-limit", cap, "--concurrency", "100"),
        ("arjun", "https://lab.invalid/", {}, "--rate-limit", "20", "-t", "5"),
        ("puredns", "lab.invalid", {"wordlist": str(words), "resolvers": str(resolvers)},
         "--rate-limit", cap, "--threads", "100"),
        ("dirsearch", "https://lab.invalid/", {"wordlist": str(words)}, "--max-rate", cap, "-t", "100"),
        ("feroxbuster", "https://lab.invalid/", {"wordlist": str(words)}, "--rate-limit", cap, "-t", "100"),
        ("gobuster", "https://lab.invalid/", {"wordlist": str(words)}, "-t", "100", None, None),
        ("wfuzz", "https://lab.invalid/", {"wordlist": str(words)}, "-t", "100", None, None),
        ("x8", "https://lab.invalid/", {"wordlist": str(words)}, "-c", "100", None, None),
        ("gospider", "https://lab.invalid/", {}, "-t", "100", "-c", "100"),
        ("hakrawler", "https://lab.invalid/", {}, "-t", "100", "-d", "0"),
        ("nomore403", "http://127.0.0.1/", {}, "--max-goroutines", "100", None, None),
        ("rustscan", "127.0.0.1", {}, "-b", "100", None, None),
    ]
    for tool, target, options, first_flag, first_value, second_flag, second_value in cases:
        command = get(tool).build_cmd(target, options, MAX_RATE_CAP)
        assert flag(command, first_flag) == first_value, (tool, command)
        if second_flag:
            assert flag(command, second_flag) == second_value, (tool, command)
    goss = get("gospider").build_cmd("https://lab.invalid/", {}, MAX_RATE_CAP)
    assert flag(goss, "-d") == "0" and flag(goss, "-k") == "0"
    nmap = get("nmap").build_cmd("127.0.0.1", {}, MAX_RATE_CAP)
    assert "--max-rate" not in nmap and "--host-timeout" not in nmap and "--max-retries" not in nmap
    naabu_service = command_for("naabu", "127.0.0.1", {"service_detection": True}, MAX_RATE_CAP)
    child = flag(naabu_service, "-nmap-cli")
    assert "--max-rate" not in child and "--host-timeout" not in child and "--max-retries" not in child
    # shuffledns keeps its native 10,000-resolve default instead of being lowered to 100.
    assert "shuffledns" not in _UNLIMITED_THREADS_TOOLS


def test_quick_archetype_is_a_small_url_and_injection_chain():
    checked = _validated(list_archetypes()[2])
    tools = [node["tool"] for node in checked["nodes"]]
    assert "subfinder" not in tools
    assert "asnmap" not in tools
    assert {"gau", "katana", "deep-crawler", "arjun", "url-triage"} <= set(tools)
    assert not (set(tools) & EXPLOITATION_TOOLS), set(tools) & EXPLOITATION_TOOLS
    nodes = {node["id"]: node for node in checked["nodes"]}
    assert nodes["params"]["input"]["from"] == ["preparams"]
    assert nodes["verify"]["tool"] == "httpx"
    assert nodes["verify"]["input"] == {
        "from": ["endpoints", "params", "params2"],
        "kind": "endpoint", "transform": "url"}
    assert nodes["verify"]["options"]["match_codes"] == "200-500"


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
    # The per-host stages and triage stay unbounded; no stage or job cap
    # drops discovered inputs.
    for identity in ("passive", "crawl", "tech", "deepjs", "triage",
                     "bucket-idor"):
        assert "max_targets" not in nodes[identity], identity


def test_url_params_recipe_adds_batched_httpx_verification():
    from warden.pipelines import url_params, validate as validate_pipeline

    controller = Controller(Scope(["lab.invalid"]), True, native_mode=True)
    try:
        spec = url_params("https://lab.invalid/", ["httpx", "katana", "arjun"], {})
        checked = validate_pipeline(controller, spec, check_tools=False)
    finally:
        asyncio.run(controller.close())
    nodes = {node["id"]: node for node in checked["nodes"]}
    assert nodes["active"]["tool"] == "httpx"
    assert nodes["active"]["options"]["match_codes"] == "200-500"
    assert nodes["active"]["input"] == {
        "from": ["katana", "arjun"], "kind": "endpoint", "transform": "url"}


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


def test_all_launchable_stages_ship_without_time_limits():
    # Every launchable stage has no wall-clock or stall timeout so a run
    # continues until its tools end.
    for archetype in list_archetypes():
        for node in _validated(archetype)["nodes"]:
            if node["tool"] == "url-triage":
                continue
            options = node.get("options") or {}
            assert options.get("timeout") == 0, (archetype["id"], node["id"])
            assert options.get("stall_timeout") == 0, (archetype["id"], node["id"])
    nodes = _validated(list_archetypes()[0])["nodes"]
    # Both script parsers take the .js URLs the crawls report as well as what
    # subjs discovers, so a host that refuses subjs' page fetches no longer
    # starves linkfinder and secretfinder.
    for identity in ("jslinks", "secrets"):
        assert next(node for node in nodes if node["id"] == identity)["input"]["from"] == [
            "scripts", "crawl", "deepjs"]


def test_recon_archetypes_keep_full_coverage_without_tool_limits():
    from warden.capacity import MAX_RATE_CAP

    recon = [item for item in list_archetypes() if item["id"] != "exploitation-only"]
    for archetype in recon:
        pipeline = archetype["pipeline"]
        assert "max_jobs" not in pipeline and pipeline["max_targets"] == 0
        assert pipeline["timeout"] == 0
        nodes = _validated(archetype)["nodes"]
        assert all("max_targets" not in node for node in nodes), archetype["id"]
        for node in nodes:
            if node["tool"] != "url-triage":
                assert node["options"]["timeout"] == 0, node["id"]
                assert node["options"]["stall_timeout"] == 0, node["id"]
                assert "stage_concurrency" not in node["options"], node["id"]
        by_tool = {}
        for node in nodes:
            by_tool.setdefault(node["tool"], []).append(node)
        for node in by_tool.get("deep-crawler", []):
            options = node["options"]
            assert options["max_urls"] == 0 and options["max_runtime"] == 0
            assert options["threads"] == 100 and options["rate"] == MAX_RATE_CAP
        for node in by_tool.get("ffuf", []):
            options = node["options"]
            assert options["threads"] == 100 and options["rate"] == MAX_RATE_CAP
            assert options["timeout"] == 0 and options["stall_timeout"] == 0
            assert options["wordlist"]  # full reviewed wordlist kept
        for node in by_tool.get("whatweb", []):
            options = node["options"]
            assert options["aggression"] == "3" and options["threads"] == 100
            assert options["timeout"] == 0 and options["stall_timeout"] == 0
        for node in by_tool.get("js-analyze", []):
            options = node["options"]
            assert options["max_files"] == 0 and options["max_file_bytes"] == 0
            assert options["timeout"] == 0 and options["stall_timeout"] == 0
        # Full enumeration coverage is kept for every recon archetype.
        for node in nodes:
            if node["tool"] == "naabu":
                assert node["options"]["top_ports"] == 0
            if node["tool"] == "katana":
                assert node["options"]["depth"] == 3
            if node["tool"] in {"gospider", "hakrawler"}:
                assert node["options"]["depth"] == 0
            if node["tool"] in {"alterx", "waymore"}:
                assert "result_limit" not in node["options"]
            if node["tool"] == "framework-playbooks":
                assert node["options"]["max_paths"] == 0


def test_exploitation_only_workflow_has_only_exploitation_tools_and_no_tool_limits():
    from warden.capacity import MAX_RATE_CAP

    archetype = next(item for item in list_archetypes() if item["id"] == "exploitation-only")
    assert [node["tool"] for node in archetype["pipeline"]["nodes"]] == list(EXPLOITATION_TOOL_ORDER)
    checked = _validated(archetype)
    tools = {node["tool"] for node in checked["nodes"]}
    assert tools == EXPLOITATION_TOOLS
    assert checked["max_targets"] == 0 and checked["timeout"] == 0
    for node in checked["nodes"]:
        assert node["input"] == "target", node["id"]
        assert node["output"] == ("endpoint" if node["tool"] == "kxss" else "finding_candidate"), node["id"]
        assert node.get("on_upstream_failure") == "skip", node["id"]
        assert "max_targets" not in node, node["id"]
        options = node["options"]
        assert options["timeout"] == 0 and options["stall_timeout"] == 0, node["id"]
    by_tool = {node["tool"]: node["options"] for node in checked["nodes"]}
    assert by_tool["sqlmap"]["level"] == 5 and by_tool["sqlmap"]["risk"] == 3
    assert by_tool["sqlmap"]["threads"] == 10
    assert by_tool["ghauri"]["level"] == 3 and by_tool["ghauri"]["threads"] == 10
    assert by_tool["commix"]["level"] == 3 and by_tool["sstimap"]["level"] == 5
    for tool in ("dalfox", "crlfuzz", "nuclei"):
        assert by_tool[tool]["threads"] == 100, tool
    assert by_tool["nuclei"]["rate"] == MAX_RATE_CAP
    assert by_tool["nuclei"]["templates_approved"] is True
    assert by_tool["xss-chrome"]["max_params"] == 0
    assert by_tool["xss-chrome"]["max_payloads"] == 0
    assert by_tool["xss-chrome"]["request_timeout"] == 0
    assert by_tool["dalfox"]["skip_headless"] is False
    phase_ids = [node_id for phase in archetype["phases"] for node_id in phase["nodes"]]
    assert phase_ids == [node["id"] for node in checked["nodes"]]

    spec = exploitation_spec("https://lab.invalid/item?id=1", ["sqlmap", "dalfox"])
    assert spec["target"] == "https://lab.invalid/item?id=1"
    assert spec["max_targets"] == 0 and spec["timeout"] == 0
    assert [node["tool"] for node in spec["nodes"]] == ["sqlmap", "dalfox"]
    assert all(node["input"] == "target" for node in spec["nodes"])
    assert all(node["options"]["timeout"] == 0 for node in spec["nodes"])
    assert [node["tool"] for node in exploitation_spec("https://lab.invalid/item?id=1")["nodes"]] == list(EXPLOITATION_TOOL_ORDER)
    import pytest
    with pytest.raises(ValueError, match="query parameter"):
        exploitation_spec("https://lab.invalid/item", ["sqlmap"])
    with pytest.raises(ValueError, match="at least one"):
        exploitation_spec("https://lab.invalid/item?id=1", [])
    with pytest.raises(ValueError, match="unknown exploitation tool"):
        exploitation_spec("https://lab.invalid/item?id=1", ["ffuf"])


def test_static_deep_recon_example_matches_the_builtin_workflow():
    import json
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "examples" / "pipelines" / "haddix-deep-recon.json"
    example = json.loads(path.read_text(encoding="utf-8"))
    archetype = next(item for item in list_archetypes() if item["id"] == "haddix-deep-recon")
    assert example["target"] == "nasa.gov"
    assert [node["id"] for node in example["nodes"]] == [
        node["id"] for node in archetype["pipeline"]["nodes"]]
    controller = Controller(Scope(["nasa.gov", "*.nasa.gov"]), True, native_mode=True)
    try:
        checked = validate(controller, example, check_tools=False)
    finally:
        asyncio.run(controller.close())
    assert "deepjs" in {node["id"] for node in checked["nodes"]}
