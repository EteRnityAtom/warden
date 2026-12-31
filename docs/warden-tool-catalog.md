# Warden tool catalog and launch support

Warden's catalog lists 113 tools. A catalog entry is an inventory record, not a
promise that Warden can launch it. Readiness reports every catalog entry:
implemented adapters and source scanners can become `ready`; entries without a
launch adapter are always `ready: false` with their role, purpose, dependencies
and unsupported reason. Inventory marks those entries `adapter: not_applicable`
(not `pending`), because Warden does not plan to launch them as target jobs.

## Support roles

- `executable`: Warden has a reviewed launch adapter or source scanner. Smoke
  evidence is still required before a card says `verified`.
- `helper`: a local pipeline utility, dependency or operator-run CLI. Warden
  does not launch it as a target job.
- `ingest-only`: the operator runs the tool externally (for example cloud
  posture audits) and keeps or ingests its reports outside Warden's target job.
- `unsupported`: Warden intentionally has no launch adapter. Active/intrusive
  tools need scope enforcement and shared request metering; browser tools,
  cloud exploitation and interactive attack consoles do not satisfy those
  controls or duplicate a supported, safer adapter.

## Entries without a launch adapter (40; `adapter: not_applicable`)

| Tool | Category | Role | Safety | Purpose | Dependencies | Why Warden does not launch it |
|---|---|---|---|---|---|---|
| aws | cloud | helper | cloud-credentials | Amazon Web Services command-line client. | AWS credentials/config | Provider CLI acts on cloud accounts outside the target scope. |
| az | cloud | helper | cloud-credentials | Microsoft Azure command-line client. | Azure CLI login/config | Provider CLI acts on cloud accounts outside the target scope. |
| gcloud | cloud | helper | cloud-credentials | Google Cloud command-line client. | gcloud config/credentials | Provider CLI acts on cloud accounts outside the target scope. |
| prowler | cloud | ingest-only | cloud-credentials | Cloud security posture and compliance auditing. | python3, cloud credentials | Operator runs it against cloud accounts; Warden does not launch provider audits. |
| scout | cloud | ingest-only | cloud-credentials | ScoutSuite multi-cloud security configuration audit. | python3, cloud credentials | Operator runs it against cloud accounts; results are external reports. |
| pacu | cloud | unsupported | intrusive | AWS exploitation framework for authorized cloud penetration tests. | python3, AWS credentials | Stateful cloud exploitation needs explicit manual authorization outside Warden. |
| cloudlist | cloud | helper | cloud-credentials | Lists assets across multiple cloud providers and configurations. | provider configs/credentials | Provider inventory helper; not scoped to one engagement target. |
| massdns | asset-discovery | helper | local | High-speed DNS resolver engine used by puredns and shuffledns. | - | Resolver dependency for supported DNS tools; no standalone target job. |
| gotator | asset-discovery | helper | local | Generates DNS wordlist permutations for subdomain discovery. | - | Local wordlist generator; Warden generates candidates from tool output. |
| gowitness | asset-discovery | unsupported | active-http | Headless-browser web screenshot and asset capture. | chromium/chrome | Browser page subrequests cannot pass through the shared request meter. |
| subjack | asset-discovery | unsupported | active-http | Subdomain takeover detection through HTTP and DNS fingerprints. | - | Active takeover probes duplicate supported subzy and have no metered route. |
| subdominator | asset-discovery | unsupported | active-http | Subdomain takeover detection with provider fingerprints. | - | Active takeover probes duplicate supported subzy and have no metered route. |
| metabigor | asset-discovery | helper | passive-third-party | Passive OSINT queries against third-party data providers. | provider API keys | Operator-run provider queries; not a target-scoped Warden job. |
| shosubgo | asset-discovery | helper | passive-third-party | Finds subdomains through the Shodan API. | SHODAN_API_KEY | Third-party provider lookup; Warden has no Shodan job adapter. |
| certstream | asset-discovery | helper | passive-third-party | Continuous Certificate Transparency stream library and client. | python3, certstream library | Unbounded stream is not a finite scoped job; use ctfr for CT lookup. |
| mapcidr | asset-discovery | helper | local | CIDR expansion, splitting and filtering utility. | - | Local address-math helper; Warden enforces scope itself. |
| cdncheck | asset-discovery | helper | passive-third-party | Classifies CDN and WAF infrastructure from addresses and responses. | - | Enrichment helper; Warden stores WAF/CDN metadata from supported probes. |
| dnsvalidator | asset-discovery | helper | local | Tests public DNS resolvers for reliability and poisoning resistance. | - | Resolver-list maintenance helper; it does not scan an engagement target. |
| vhostscan | asset-discovery | unsupported | intrusive | Virtual-host discovery and host-header fuzzing. | python3 | Active host-header probing duplicates supported ffuf virtual-host mode. |
| jsluice | enumeration | helper | local | Extracts URLs, paths and secrets from JavaScript files. | - | Local parser; Warden has js-analyze, linkfinder and secretfinder jobs. |
| paramspider | enumeration | helper | passive-third-party | Mines URL parameters from passive web archives. | python3 | Passive provider helper duplicates supported waymore and gau collection. |
| 400ok | enumeration | unsupported | intrusive | Probes 403/401 bypass payloads and access-control mistakes. | - | Active bypass probing duplicates supported nomore403; needs explicit controls. |
| byp4xx | enumeration | unsupported | intrusive | Automated 403/401 bypass testing with header and path tricks. | - | Active bypass probing duplicates supported nomore403; needs explicit controls. |
| Gxss | candidate-testing | unsupported | active-http | Checks URL parameters for reflected XSS with dalfox-style probes. | go | Active reflection probes duplicate supported kxss and dalfox; no metered route. |
| nosqlmap | candidate-testing | unsupported | intrusive | NoSQL injection detection and exploitation tool. | python3 | Exploitation payloads need manual authorization and are not a metered adapter. |
| jwt_tool | candidate-testing | unsupported | intrusive | JSON Web Token testing, tampering and forgery toolkit. | python3, PyJWT, requests | Stateful token attacks are not a generic scan job and need explicit manual use. |
| graphql-cop | candidate-testing | unsupported | active-http | Audits GraphQL endpoints for common configuration weaknesses. | python3 | Active GraphQL probes duplicate supported graphw00f; no metered route. |
| clairvoyance | candidate-testing | unsupported | active-http | Recovers GraphQL schema details without introspection. | python3 | Active schema probing needs a reviewed metered transport. |
| graphqlmap | candidate-testing | unsupported | intrusive | GraphQL exploitation and injection console. | python3 | Interactive exploitation needs manual authorization outside Warden. |
| tplmap | candidate-testing | unsupported | intrusive | Server-side template injection detection and exploitation. | python3 | Exploitation needs manual authorization and does not fit the metered job model. |
| gopherus | candidate-testing | helper | exploit-helper | Generates offline gopher exploit payloads for manual testing. | python3 | Offline exploit payload generator; never launched automatically by Warden. |
| phpggc | candidate-testing | helper | exploit-helper | Generates PHP unserialize gadget chains for manual testing. | php | Offline exploit payload generator; never launched automatically by Warden. |
| ysoserial | candidate-testing | helper | exploit-helper | Generates Java deserialization gadget payloads for manual testing. | java | Offline exploit payload generator; never launched automatically by Warden. |
| anew | pipeline | helper | local | Appends unique lines from stdin to a local file. | - | Local pipeline filter; Warden stores candidates itself. |
| gf | pipeline | helper | local | Matches URLs against named grep patterns. | - | Local pipeline filter; no target traffic or Warden job contract. |
| qsreplace | pipeline | helper | local | Replaces query-string values in a URL list. | - | Local URL transformation helper; Warden manages payload options per tool. |
| unfurl | pipeline | helper | local | Extracts and filters URL components from input. | python3 | Local URL parsing helper; candidates are normalised by Warden. |
| uro | pipeline | helper | local | Removes duplicate and redundant URLs from a list. | python3 | Local deduplication helper; Warden deduplicates candidates internally. |
| notify | pipeline | helper | external-side-effect | Sends scan notifications to chat, webhook and file providers. | provider webhook/config | Notification utility has side effects and is not a target job. |
| proxychains4 | pipeline | helper | routing-dependency | LD_PRELOAD proxy wrapper used by Warden's proxychains route. | system package proxychains4 | Routing dependency used internally by `warden.routing`, not a scan adapter. |

## Safety notes for unsupported tools

None of the unsupported tools has an adapter, so Warden cannot launch them by
name, in a pipeline, from the web console, or through the daemon. They remain
listed in the catalog and readiness view with `launchable: false`,
`ready: false`, `blocked_reason`/`unsupported_reason`, `safety` and their
required inputs so an operator can use them manually if their engagement rules
allow it. If an adapter is added later, intrusive tools must use explicit
authorization, scope enforcement, the shared request meter and bounded retries
before they can be marked ready.
