#!/usr/bin/env python3
"""Verify hit-only adapters against the deliberately vulnerable loopback lab."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from lab_vuln import make_cert, serve

from warden.adapters.registry import ADAPTERS, record_smoke
from warden.core import Controller, Scope

PASSIVE = {  # tool: (target template, expected candidate kind)
    "dalfox": ("{base}/echo?q=hi", "finding_candidate"),
    "graphw00f": ("{base}/graphql", "endpoint"),
    "wafw00f": ("{wafbase}/", "endpoint"),
    "arjun": ("{base}/parameters", "endpoint"),
    "x8": ("{base}/parameters", "endpoint"),
    "sqlmap": ("{base}/sql?id=1", "finding_candidate"),
    "ghauri": ("{base}/sql?id=1", "finding_candidate"),
    "commix": ("{base}/cmd?ip=127.0.0.1", "finding_candidate"),
    "crlfuzz": ("{base}/crlf?next=1", "finding_candidate"),
    "testssl": ("https://127.0.0.1:{tlsport}", "service"),
    "rustscan": ("127.0.0.1", "service"),
}


async def main(names: list[str], record: bool = False) -> int:
    from warden.environment import configure_path, data_root

    configure_path()
    evidence_path = data_root() / "smoke.json"
    original_data = os.environ.get("XDG_DATA_HOME")
    temporary = tempfile.TemporaryDirectory(prefix="warden-vulnlab-", dir="/dev/shm")
    work = Path(temporary.name)
    certs = make_cert(work)
    server, port = serve()
    tls_server, tls_port = (serve(tls_dir=certs) if certs else (None, None))
    waf_server, waf_port = serve(waf=True)
    base = f"http://127.0.0.1:{port}"
    waf_base = f"http://127.0.0.1:{waf_port}"
    os.environ["XDG_DATA_HOME"] = str(work / "data")
    wordlist = work / "params.txt"
    wordlist.write_text("q\nid\nurl\nnext\n", encoding="utf-8")
    rows, evidence = {}, []
    try:
        for name in (names or list(PASSIVE)):
            adapter = ADAPTERS.get(name)
            target, expected = PASSIVE[name]
            target = target.format(base=base, tlsport=tls_port or port, wafbase=waf_base)
            spec = getattr(adapter, "spec", None)
            supported = set(spec.options) if spec else set()
            controller = Controller(Scope(["127.0.0.1/32"]), True, parallel=1, rate_cap=5)
            # Ghauri keeps probing payload families after the first request;
            # use a realistic budget rather than treating normal work as a stall.
            options = {"timeout": 600 if name in {"ghauri", "testssl"} else 360,
                       "rate": 1 if spec is not None and "rate" not in spec.options
                                    and not controller._uses_meter(name) else 5}
            if name == "arjun":
                options["stall_timeout"] = 900
            if "threads" in supported:
                options["threads"] = 2
            if "wordlist" in supported:
                options["wordlist"] = str(wordlist)
            if "ports" in supported:
                options["ports"] = str(port)
            try:
                result = await asyncio.wait_for(
                    controller.smoke(name, target, options, expected), options["timeout"] + 180)
            except Exception as exc:  # noqa: BLE001
                rows[name] = {"verdict": "error", "detail": f"{type(exc).__name__}: {exc}"}
                print(f"{name:12s} ERROR {rows[name]['detail'][:120]}", flush=True)
                continue
            finally:
                await controller.close()
            result["expected_kind"] = expected
            evidence.append(result)
            job = controller.jobs.get(result.get("job"))
            rows[name] = {"verdict": "verified" if result.get("compatible") else "no-hit",
                          "state": result.get("state"),
                          "produced": result.get("produced_expected_output"),
                          "reason": getattr(job, "reason", result.get("reason")),
                          "stderr": result.get("stderr_tail", []), "output": result.get("output_tail", []),
                          "requests_sent": result.get("requests_sent", 0)}
            print(f"{name:12s} {rows[name]['verdict'].upper():8s} state={rows[name]['state']} "
                  f"produced={rows[name]['produced']} reason={rows[name]['reason']}", flush=True)
    finally:
        if original_data is None:
            os.environ.pop("XDG_DATA_HOME", None)
        else:
            os.environ["XDG_DATA_HOME"] = original_data
        server.shutdown(); server.server_close()
        waf_server.shutdown(); waf_server.server_close()
        if tls_server is not None:
            tls_server.shutdown(); tls_server.server_close()
        (ROOT / "reports").mkdir(exist_ok=True)
        (ROOT / "reports" / "vuln_lab_matrix.json").write_text(
            json.dumps({"fixture": base, "rows": rows}, indent=2), encoding="utf-8")
        print(json.dumps({k: v["verdict"] for k, v in rows.items()}))
        if record and evidence:
            record_smoke(evidence_path, evidence)
        temporary.cleanup()
    return 0 if rows and all(row["verdict"] == "verified" for row in rows.values()) else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", nargs="*", choices=list(PASSIVE))
    parser.add_argument("--record", action="store_true", help="retain fingerprinted real verdicts in current Warden state")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(main(args.tools, args.record)))
