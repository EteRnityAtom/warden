"""Reviewed mappings to primary v32 categories; attempts never mean tested-clean."""

TITLES = {
    "command": "Remote Code Execution — OS Command Injection",
    "sqli": "SQL Injection — Full Testing Matrix",
    "ssrf": "Server-Side Request Forgery (SSRF) — Full Chain",
    "ssti": "Server-Side Template Injection (SSTI)",
    "xxe": "XML External Entity (XXE) Injection",
    "xss": "Reflected XSS — Systematic Detection",
    "smuggling": "HTTP Request Smuggling",
    "takeover": "Subdomain Takeover",
    "graphql": "GraphQL Vulnerabilities — Full Testing Matrix",
    "crlf": "HTTP Parameter Pollution & CRLF Injection",
    "cloud": "Cloud Security Misconfigurations (AWS/GCP/Azure/K8s)",
    "bypass": "403/401 Forbidden Bypass -- Complete Technique Matrix",
    "tls": "Cryptographic Vulnerabilities -- TLS, Tokens, Padding Oracles & JWT",
    "recon": "Information Disclosure & Reconnaissance",
}
TOOLS = {
    "gitleaks": "recon", "trufflehog": "recon",
    "sqlmap": "sqli", "ghauri": "sqli", "commix": "command", "dalfox": "xss",
    "smuggler": "smuggling", "subzy": "takeover", "graphw00f": "graphql",
    "crlfuzz": "crlf", "nomore403": "bypass", "sslscan": "tls", "sslyze": "tls",
    "testssl": "tls", "tlsx": "tls", "ingest:prowler": "cloud", "ingest:scoutsuite": "cloud", "ingest:pacu": "cloud",
    **dict.fromkeys(("subfinder", "assetfinder", "amass", "puredns", "shuffledns", "dnsx",
                     "httpx", "naabu", "masscan", "nmap", "rustscan", "gau", "waybackurls",
                     "urlfinder", "waymore", "katana", "gospider", "hakrawler", "feroxbuster",
                     "dirsearch", "gobuster", "wfuzz", "arjun", "x8", "linkfinder", "subjs",
                     "secretfinder", "cero", "ctfr", "alterx", "dnsgen", "asnmap", "kxss", "whatweb",
                     "openintel-subs", "httpx-waf"), "recon"),
}


def titles_for(tool: str, record: dict | None = None) -> set[str]:
    if tool in TOOLS:
        return {TITLES[TOOLS[tool]]}
    if tool == "nuclei" and isinstance(record, dict):
        info = record.get("info")
        tags = info.get("tags", []) if isinstance(info, dict) else []
        tags = tags.split(",") if isinstance(tags, str) else tags
        if isinstance(tags, list):
            return {TITLES[tag] for tag in tags if isinstance(tag, str) and tag in TITLES}
    return set()
