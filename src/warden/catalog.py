"""Required toolkit inventory. Inventory is separate from verified adapters."""
from __future__ import annotations

from .core import TOOLS

MVP_REQUIRED = {"subfinder", "httpx", "ffuf", "nuclei", "katana", "bbot"}
# Tools whose required input Warden cannot supply itself: readiness reports
# them unready until the operator names the file, and the inventory/doctor rows
# name the same input so "installed" is never read as "ready to launch".
OPERATOR_INPUTS = {"dmarc-recon": ("dmarc_db",), "openintel-subs": ("openintel_db",)}
RUNTIME_REQUIRED = TOOLS | {"bbot", "trickest-cli", "notify"}

GROUPS = {
    "asset-discovery": "subfinder assetfinder amass bbot puredns massdns dnsgen gotator alterx shuffledns dnsx httpx naabu masscan nmap rustscan gowitness subzy subjack subdominator gau waybackurls waymore urlfinder katana deep-crawler gospider hakrawler gitleaks trufflehog github-subdomains metabigor asnmap shosubgo cero tlsx certstream ctfr mapcidr cdncheck dnsvalidator vhostscan git-dumper githack dmarc-recon openintel-subs httpx-waf".split(),  # noqa: SIM905
    "cloud": "aws az gcloud prowler scout pacu cloud_enum cloudlist trickest-cli".split(),  # noqa: SIM905
    "enumeration": "whatweb ffuf feroxbuster dirsearch gobuster wfuzz kiterunner jsluice linkfinder secretfinder subjs js-analyze framework-playbooks arjun x8 paramspider nomore403 400ok byp4xx tracking-relations".split(),  # noqa: SIM905
    "candidate-testing": "xss-chrome dalfox kxss Gxss sqlmap ghauri nosqlmap commix sstimap jwt_tool graphql-cop clairvoyance graphw00f graphqlmap tplmap crlfuzz interactsh-client gopherus testssl sslyze sslscan wafw00f nuclei phpggc ysoserial ws-fuzz".split(),  # noqa: SIM905
    "pipeline": "anew gf qsreplace unfurl uro notify proxychains4 semgrep opengrep npm-audit yarn-audit".split(),  # noqa: SIM905
}

# The 40 catalog entries without a Warden launch adapter. Each entry answers
# what the tool is, how it is meant to be used (helper, ingest-only, helper
# dependency, or intentionally unsupported), what it needs, and why Warden does
# not launch it. These are not pending implementations; inventory reports their
# adapter as ``not_applicable`` and none is marked executable or ready.
PENDING_TOOLS = {
    "massdns": {
        "purpose": "High-speed DNS resolver engine used by puredns and shuffledns.",
        "role": "helper", "safety": "local", "dependencies": [],
        "reason": "resolver dependency for supported DNS tools; no standalone target job",
    },
    "gotator": {
        "purpose": "Generates DNS wordlist permutations for subdomain discovery.",
        "role": "helper", "safety": "local", "dependencies": [],
        "reason": "local wordlist generator; Warden generates candidates from tool output",
    },
    "gowitness": {
        "purpose": "Headless-browser web screenshot and asset capture.",
        "role": "unsupported", "safety": "active-http", "dependencies": ["chromium/chrome"],
        "reason": "browser page subrequests cannot pass through the shared request meter",
    },
    "subjack": {
        "purpose": "Subdomain takeover detection through HTTP and DNS fingerprints.",
        "role": "unsupported", "safety": "active-http", "dependencies": [],
        "reason": "active takeover probes duplicate supported subzy and have no metered route",
    },
    "subdominator": {
        "purpose": "Subdomain takeover detection with provider fingerprints.",
        "role": "unsupported", "safety": "active-http", "dependencies": [],
        "reason": "active takeover probes duplicate supported subzy and have no metered route",
    },
    "metabigor": {
        "purpose": "Passive OSINT queries against third-party data providers.",
        "role": "helper", "safety": "passive-third-party", "dependencies": ["provider API keys"],
        "reason": "operator-run provider queries; not a target-scoped Warden job",
    },
    "shosubgo": {
        "purpose": "Finds subdomains through the Shodan API.",
        "role": "helper", "safety": "passive-third-party", "dependencies": ["SHODAN_API_KEY"],
        "reason": "third-party provider lookup; Warden has no Shodan job adapter",
    },
    "certstream": {
        "purpose": "Continuous Certificate Transparency stream library and client.",
        "role": "helper", "safety": "passive-third-party", "dependencies": ["python3", "certstream library"],
        "reason": "unbounded stream is not a finite scoped job; use ctfr for CT lookup",
    },
    "mapcidr": {
        "purpose": "CIDR expansion, splitting and filtering utility.",
        "role": "helper", "safety": "local", "dependencies": [],
        "reason": "local address-math helper; Warden enforces scope itself",
    },
    "cdncheck": {
        "purpose": "Classifies CDN and WAF infrastructure from addresses and responses.",
        "role": "helper", "safety": "passive-third-party", "dependencies": [],
        "reason": "enrichment helper; Warden stores WAF/CDN metadata from supported probes",
    },
    "dnsvalidator": {
        "purpose": "Tests public DNS resolvers for reliability and poisoning resistance.",
        "role": "helper", "safety": "local", "dependencies": [],
        "reason": "resolver-list maintenance helper; it does not scan an engagement target",
    },
    "vhostscan": {
        "purpose": "Virtual-host discovery and host-header fuzzing.",
        "role": "unsupported", "safety": "intrusive", "dependencies": ["python3"],
        "reason": "active host-header probing duplicates supported ffuf virtual-host mode",
    },
    "aws": {
        "purpose": "Amazon Web Services command-line client.",
        "role": "helper", "safety": "cloud-credentials", "dependencies": ["AWS credentials/config"],
        "reason": "provider CLI acts on cloud accounts outside the target scope",
    },
    "az": {
        "purpose": "Microsoft Azure command-line client.",
        "role": "helper", "safety": "cloud-credentials", "dependencies": ["Azure CLI login/config"],
        "reason": "provider CLI acts on cloud accounts outside the target scope",
    },
    "gcloud": {
        "purpose": "Google Cloud command-line client.",
        "role": "helper", "safety": "cloud-credentials", "dependencies": ["gcloud config/credentials"],
        "reason": "provider CLI acts on cloud accounts outside the target scope",
    },
    "prowler": {
        "purpose": "Cloud security posture and compliance auditing.",
        "role": "ingest-only", "safety": "cloud-credentials", "dependencies": ["python3", "cloud credentials"],
        "reason": "operator runs it against cloud accounts; Warden does not launch provider audits",
    },
    "scout": {
        "purpose": "ScoutSuite multi-cloud security configuration audit.",
        "role": "ingest-only", "safety": "cloud-credentials", "dependencies": ["python3", "cloud credentials"],
        "reason": "operator runs it against cloud accounts; results are external reports",
    },
    "pacu": {
        "purpose": "AWS exploitation framework for authorized cloud penetration tests.",
        "role": "unsupported", "safety": "intrusive", "dependencies": ["python3", "AWS credentials"],
        "reason": "stateful cloud exploitation needs explicit manual authorization outside Warden",
    },
    "cloudlist": {
        "purpose": "Lists assets across multiple cloud providers and configurations.",
        "role": "helper", "safety": "cloud-credentials", "dependencies": ["provider configs/credentials"],
        "reason": "provider inventory helper; not scoped to a single engagement target",
    },
    "jsluice": {
        "purpose": "Extracts URLs, paths and secrets from JavaScript files.",
        "role": "helper", "safety": "local", "dependencies": [],
        "reason": "local parser; Warden already has js-analyze, linkfinder and secretfinder jobs",
    },
    "paramspider": {
        "purpose": "Mines URL parameters from passive web archives.",
        "role": "helper", "safety": "passive-third-party", "dependencies": ["python3"],
        "reason": "passive provider helper duplicates supported waymore and gau collection",
    },
    "400ok": {
        "purpose": "Probes 403/401 bypass payloads and access-control mistakes.",
        "role": "unsupported", "safety": "intrusive", "dependencies": [],
        "reason": "active bypass probing duplicates supported nomore403; needs explicit controls",
    },
    "byp4xx": {
        "purpose": "Automated 403/401 bypass testing with header and path tricks.",
        "role": "unsupported", "safety": "intrusive", "dependencies": [],
        "reason": "active bypass probing duplicates supported nomore403; needs explicit controls",
    },
    "Gxss": {
        "purpose": "Checks URL parameters for reflected XSS with dalfox-style probes.",
        "role": "unsupported", "safety": "active-http", "dependencies": ["go"],
        "reason": "active reflection probes duplicate supported kxss and dalfox; no metered route",
    },
    "nosqlmap": {
        "purpose": "NoSQL injection detection and exploitation tool.",
        "role": "unsupported", "safety": "intrusive", "dependencies": ["python3"],
        "reason": "exploitation payloads need manual authorization and are not a metered adapter",
    },
    "jwt_tool": {
        "purpose": "JSON Web Token testing, tampering and forgery toolkit.",
        "role": "unsupported", "safety": "intrusive", "dependencies": ["python3", "PyJWT", "requests"],
        "reason": "stateful token attacks are not a generic scan job and need explicit manual use",
    },
    "graphql-cop": {
        "purpose": "Audits GraphQL endpoints for common configuration weaknesses.",
        "role": "unsupported", "safety": "active-http", "dependencies": ["python3"],
        "reason": "active GraphQL probes duplicate supported graphw00f; no metered route",
    },
    "clairvoyance": {
        "purpose": "Recovers GraphQL schema details without introspection.",
        "role": "unsupported", "safety": "active-http", "dependencies": ["python3"],
        "reason": "active schema probing needs a reviewed metered transport",
    },
    "graphqlmap": {
        "purpose": "GraphQL exploitation and injection console.",
        "role": "unsupported", "safety": "intrusive", "dependencies": ["python3"],
        "reason": "interactive exploitation needs manual authorization outside Warden",
    },
    "tplmap": {
        "purpose": "Server-side template injection detection and exploitation.",
        "role": "unsupported", "safety": "intrusive", "dependencies": ["python3"],
        "reason": "exploitation tool needs manual authorization and does not fit the metered job model",
    },
    "gopherus": {
        "purpose": "Generates offline gopher exploit payloads for manual testing.",
        "role": "helper", "safety": "exploit-helper", "dependencies": ["python3"],
        "reason": "offline exploit payload generator; never launched automatically by Warden",
    },
    "phpggc": {
        "purpose": "Generates PHP unserialize gadget chains for manual testing.",
        "role": "helper", "safety": "exploit-helper", "dependencies": ["php"],
        "reason": "offline exploit payload generator; never launched automatically by Warden",
    },
    "ysoserial": {
        "purpose": "Generates Java deserialization gadget payloads for manual testing.",
        "role": "helper", "safety": "exploit-helper", "dependencies": ["java"],
        "reason": "offline exploit payload generator; never launched automatically by Warden",
    },
    "anew": {
        "purpose": "Appends unique lines from stdin to a local file.",
        "role": "helper", "safety": "local", "dependencies": [],
        "reason": "local pipeline filter; Warden stores candidates itself",
    },
    "gf": {
        "purpose": "Matches URLs against named grep patterns.",
        "role": "helper", "safety": "local", "dependencies": [],
        "reason": "local pipeline filter; no target traffic or Warden job contract",
    },
    "qsreplace": {
        "purpose": "Replaces query-string values in a URL list.",
        "role": "helper", "safety": "local", "dependencies": [],
        "reason": "local URL transformation helper; Warden manages payload options per tool",
    },
    "unfurl": {
        "purpose": "Extracts and filters URL components from input.",
        "role": "helper", "safety": "local", "dependencies": ["python3"],
        "reason": "local URL parsing helper; candidates are normalised by Warden",
    },
    "uro": {
        "purpose": "Removes duplicate and redundant URLs from a list.",
        "role": "helper", "safety": "local", "dependencies": ["python3"],
        "reason": "local deduplication helper; Warden deduplicates candidates internally",
    },
    "notify": {
        "purpose": "Sends scan notifications to chat, webhook and file providers.",
        "role": "helper", "safety": "external-side-effect", "dependencies": ["provider webhook/config"],
        "reason": "notification utility has side effects and is not a target job",
    },
    "proxychains4": {
        "purpose": "LD_PRELOAD proxy wrapper used by Warden's proxychains route.",
        "role": "helper", "safety": "routing-dependency", "dependencies": ["system package proxychains4"],
        "reason": "routing dependency used internally by warden.routing, not a scan adapter",
    },
}


def all_tools() -> list[str]:
    return [name for names in GROUPS.values() for name in names]


def pending_metadata(name: str) -> dict | None:
    entry = PENDING_TOOLS.get(name)
    return dict(entry) if entry is not None else None



def inventory(*, native_mode=False) -> list[dict]:
    from .adapters.registry import SPEC_BY_NAME, compatibility, custom_report
    from .environment import data_root, installed_binary
    from .install import BY_DESIGN, shipped_tools
    from .source_jobs import TOOLS as source_tools

    binaries = shipped_tools()
    evidence = {row["name"]: row["compatibility"] for row in compatibility(data_root() / "smoke.json", native_mode=native_mode)}
    rows = []
    for category, names in GROUPS.items():
        for name in names:
            executable = binaries.get("trickest" if name == "trickest-cli" else name, name)
            implemented = name in TOOLS | source_tools or name in {"bbot", "trickest-cli"}
            metadata = pending_metadata(name)
            spec = SPEC_BY_NAME.get(name)
            if implemented:
                mode = ('source-job' if name in source_tools else 'target-job' if name in TOOLS else
                        'integration')
                purpose = getattr(spec, 'notes', '') or {
                    'bbot': 'Automated OSINT and recon framework integration.',
                    'trickest-cli': 'Trickest workflow integration with reviewed bindings.',
                    'httpx': 'HTTP probing, status, title, technology and host metadata.',
                    'subfinder': 'Passive subdomain enumeration across configured providers.',
                    'ffuf': 'Web content, virtual-host and parameter fuzzing.',
                    'nuclei': 'Template-driven vulnerability and exposure scanning.',
                    'katana': 'Web crawling and URL/endpoint discovery.',
                    'whatweb': 'Web technology fingerprinting.',
                }.get(name, f'Reviewed Warden adapter for {name}.')
                role, safety = 'executable', 'reviewed-adapter'
                dependencies, reason = [], ''
            else:
                if metadata is None:
                    raise RuntimeError(f"catalog tool {name} has no support metadata")
                mode = metadata['role']
                purpose = metadata['purpose']
                role = metadata['role']
                safety = metadata['safety']
                dependencies = list(metadata['dependencies'])
                reason = metadata['reason']
            blocked = '' if native_mode else getattr(spec, 'blocked_reason', '')
            rows.append({"name": name, "category": category,
                         'support_mode': mode, 'role': role,
                         'purpose': purpose, 'safety': safety,
                         'dependencies': dependencies,
                         'unsupported_reason': '' if implemented else reason,
                         'intentionally_unsupported': not implemented,
                         'launchable': implemented and not blocked,
                         'blocked_reason': blocked,
                         'by_design': name in BY_DESIGN,
                         "present": installed_binary(executable) is not None,
                         "mvp_required": name in MVP_REQUIRED,
                         "runtime_required": name in RUNTIME_REQUIRED,
                         "adapter": "implemented" if implemented else "not_applicable",
                         'verify_with': ('run-source' if name in source_tools else
                                         'launch-bbot' if name == 'bbot' else
                                         'run-trickest' if name == 'trickest-cli' else
                                         'smoke' if name in SPEC_BY_NAME else None),
                         'required_inputs': list(OPERATOR_INPUTS.get(name, ())),
                         "job_kind": "source" if name in source_tools else
                                     'integration' if mode == 'integration' else
                                     'target' if mode == 'target-job' else None,
                         "smoke": evidence.get(name, "unverified")})
    rows.extend({'name': item['name'], 'category': 'custom', 'support_mode': 'custom-job',
                 'role': 'executable', 'purpose': item.get('description', 'User-defined tool'),
                 'safety': 'user-defined', 'dependencies': [], 'unsupported_reason': '',
                 'intentionally_unsupported': False,
                 'launchable': True, 'blocked_reason': '', 'present': item['installed'],
                 'mvp_required': False, 'runtime_required': True, 'adapter': 'implemented',
                 'job_kind': 'target', 'smoke': evidence.get(item['name'], 'unverified')} for item in custom_report())
    listed = {row['name'] for row in rows}
    for name in sorted(TOOLS - listed):
        executable = binaries.get(name, name)
        blocked = '' if native_mode else getattr(SPEC_BY_NAME.get(name), 'blocked_reason', '')
        spec = SPEC_BY_NAME.get(name)
        rows.append({'name': name, 'category': 'adapter', 'support_mode': 'target-job',
                     'role': 'executable', 'purpose': getattr(spec, 'notes', ''),
                     'safety': 'reviewed-adapter', 'dependencies': [],
                     'unsupported_reason': '', 'intentionally_unsupported': False,
                     'launchable': not blocked, 'blocked_reason': blocked,
                     'verify_with': 'smoke', 'required_inputs': list(OPERATOR_INPUTS.get(name, ())),
                     'by_design': name in BY_DESIGN,
                     'present': installed_binary(executable) is not None, 'mvp_required': name in MVP_REQUIRED,
                     'runtime_required': True, 'adapter': 'implemented', 'job_kind': 'target',
                     'smoke': evidence.get(name, 'unverified')})
    return rows
