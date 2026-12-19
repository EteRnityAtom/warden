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
            mode = ('source-job' if name in source_tools else 'target-job' if name in TOOLS else
                    'report-ingestion' if name in {'prowler', 'scout', 'pacu'} else
                    'integration' if name in {'bbot', 'trickest-cli'} else 'install-only')
            rows.append({"name": name, "category": category,
                         'support_mode': mode,
                         'launchable': name in TOOLS | source_tools | {'bbot', 'trickest-cli'}
                                       and (native_mode or not getattr(SPEC_BY_NAME.get(name), 'blocked_reason', '')),
                         'blocked_reason': '' if native_mode else getattr(SPEC_BY_NAME.get(name), 'blocked_reason', ''),
                         'by_design': name in BY_DESIGN,
                         "present": installed_binary(executable) is not None,
                         "mvp_required": name in MVP_REQUIRED,
                         "runtime_required": name in RUNTIME_REQUIRED,
                         "adapter": "implemented" if name in TOOLS | source_tools or name in {"bbot", "trickest-cli"} else "pending",
                         'verify_with': ('run-source' if name in source_tools else
                                         'launch-bbot' if name == 'bbot' else
                                         'run-trickest' if name == 'trickest-cli' else
                                         'smoke' if name in SPEC_BY_NAME else None),
                         'required_inputs': list(OPERATOR_INPUTS.get(name, ())),
                         "job_kind": "source" if name in source_tools else 'report' if mode == 'report-ingestion' else
                                     'integration' if mode == 'integration' else 'target' if mode == 'target-job' else None,
                         "smoke": evidence.get(name, "unverified")})
    rows.extend({'name': item['name'], 'category': 'custom', 'support_mode': 'custom-job',
                 'launchable': True, 'blocked_reason': '', 'present': item['installed'],
                 'mvp_required': False, 'runtime_required': True, 'adapter': 'implemented',
                 'job_kind': 'target', 'smoke': evidence.get(item['name'], 'unverified')} for item in custom_report())
    listed = {row['name'] for row in rows}
    for name in sorted(TOOLS - listed):
        executable = binaries.get(name, name)
        blocked = '' if native_mode else getattr(SPEC_BY_NAME.get(name), 'blocked_reason', '')
        rows.append({'name': name, 'category': 'adapter', 'support_mode': 'target-job',
                     'launchable': not blocked, 'blocked_reason': blocked,
                     'verify_with': 'smoke', 'required_inputs': list(OPERATOR_INPUTS.get(name, ())),
                     'by_design': name in BY_DESIGN,
                     'present': installed_binary(executable) is not None, 'mvp_required': name in MVP_REQUIRED,
                     'runtime_required': True, 'adapter': 'implemented', 'job_kind': 'target',
                     'smoke': evidence.get(name, 'unverified')})
    return rows
