from warden.compatibility import compatibility_matrix
from warden.param_attacks import attack_for_id, attack_view


def test_portswigger_parameter_playbooks_cover_the_param_driven_attack_classes():
    view = attack_view()
    assert view["schema"] == 1
    assert view["attack_count"] == 12
    assert {"sqli", "nosql", "cmdi", "ssti", "xss", "traversal", "xxe",
            "ssrf", "redirect", "crlf", "idor", "parameter_pollution"} <= {
        attack["id"] for attack in view["attacks"]
    }
    assert any("portswigger.net/web-security" in source["url"] for source in view["sources"])
    for attack in view["attacks"]:
        assert attack["bucket"] in view["buckets"] or attack["id"] == "parameter_pollution"
        assert attack["topic"].startswith("https://portswigger.net/")
        assert attack["labs"]
        assert all(lab["url"].startswith("https://portswigger.net/") for lab in attack["labs"])
        assert attack["detection"] and attack["safe_validation"] and attack["false_positives"]
        assert attack["validation_tools"] == tuple(attack["validation_tools"])
    assert attack_for_id("SQLI")["label"] == "SQL injection"
    assert attack_for_id("missing") is None


def test_playbooks_are_exposed_over_a_local_read_only_route():
    from warden.web import LOCAL_GET_ROUTES, Handler

    assert "/api/param-attacks" in LOCAL_GET_ROUTES
    view = Handler.__new__(Handler)._api("/api/param-attacks", {})
    assert view["attack_count"] == 12
    assert view["buckets"]["sqli"] == ["sqli"]


def test_compatibility_matrix_covers_every_ordered_pair_without_traffic():
    matrix = compatibility_matrix()
    assert matrix["mode"] == "contract-shape"
    assert matrix["traffic"] is False
    assert matrix["dynamic_execution"] is False
    assert matrix["active_tool_count"] >= 45
    assert matrix["pair_count"] == matrix["active_tool_count"] * (matrix["active_tool_count"] - 1)
    assert all(row["status"] in {"compatible", "compatible_with_parameter_filter",
                                 "requires_parameterized_endpoint", "incompatible"}
               for row in matrix["pairs"])
    assert {tool["name"] for tool in matrix["tools"]} >= {
        "katana", "ffuf", "sslscan", "dalfox", "sqlmap", "gau", "url-triage",
    }


def test_compatibility_matrix_explains_named_handoffs_and_exclusions():
    matrix = compatibility_matrix()
    by_pair = {(row["producer"], row["consumer"]): row for row in matrix["pairs"]}
    assert by_pair[("ffuf", "katana")]["status"] == "compatible"
    assert by_pair[("katana", "sslscan")]["status"] == "compatible"
    assert by_pair[("katana", "dalfox")]["status"] == "compatible_with_parameter_filter"
    assert by_pair[("naabu", "dalfox")]["status"] == "requires_parameterized_endpoint"
    assert by_pair[("subfinder", "url-triage")]["status"] == "incompatible"
    excluded = {tool["name"] for tool in matrix["tools"] if tool["excluded"]}
    assert {"cloud_enum", "interactsh-client", "kiterunner", "smuggler"} <= excluded


def test_compatibility_matrix_is_exposed_over_a_local_read_only_route():
    from warden.web import LOCAL_GET_ROUTES, Handler

    assert "/api/tool-compatibility" in LOCAL_GET_ROUTES
    matrix = Handler.__new__(Handler)._api("/api/tool-compatibility", {})
    assert matrix["pair_count"] > 2000
    assert matrix["traffic"] is False
