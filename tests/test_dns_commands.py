import pytest

from warden.adapters.registry import get
from warden.cli import parser
from warden.core import Rejected
from warden.tui import WardenApp


def test_dns_tools_consume_selected_resolvers_and_native_limits(tmp_path):
    words, resolvers = tmp_path / "words", tmp_path / "resolvers"
    words.write_text("www\n")
    resolvers.write_text("192.0.2.53\n")
    options = {"wordlist": str(words), "resolvers": str(resolvers), "rate": 1}
    pure = get("puredns").build_cmd("example.com", options, 5)
    assert pure[pure.index("--resolvers") + 1] == str(resolvers)
    assert pure[pure.index("--rate-limit") + 1] == "1"
    assert pure[pure.index("--rate-limit-trusted") + 1] == "1"
    with pytest.raises(Rejected, match="explicitly selected"):
        get("puredns").build_cmd("example.com", {**options, "trusted_only": True}, 5)
    shuffle = get("shuffledns").build_cmd("example.com", options, 5)
    assert shuffle[shuffle.index("-mode") + 1] == "bruteforce"
    assert "-t" not in shuffle and "-wt" not in shuffle
    assert "-duc" in shuffle
    tuned = get("shuffledns").build_cmd("example.com", {**options, "threads": 4}, 5)
    assert tuned[tuned.index("-t") + 1] == "4"


def test_dns_trust_selection_is_available_in_cli_and_tui():
    args = parser().parse_args(["run", "puredns", "example.com", "--trusted-resolvers", "/trusted",
                                "--trusted-only"])
    assert args.trusted_only and args.trusted_resolvers == "/trusted"
    request = WardenApp._parse_command("run puredns example.com trusted_resolvers=/trusted trusted_only=true")
    assert request["options"]["trusted_only"] is True
    assert request["options"]["trusted_resolvers"] == "/trusted"
