# Deep Recon 2026 — research-backed full-surface methodology

This document records the recon methodology distilled from public operator and
framework playbooks (Jason Haddix's TBHM wide-then-deep loop, NahamSec's recon
talks, ProjectDiscovery's discovery-to-validation flow, reconFTW, BBOT,
reNgine, Osmedeus, Trickest and can-i-take-over-xyz), and how each step maps
to Warden's `deep-recon-2026` workflow archetype.

The method keeps one rule above every tool: **discover broadly, gate cheaply,
verify everything, and stay inside the daemon's scope and rate limits**.

## 1. Operating rules

1. **Scope first.** The daemon allow-list is the only scope authority. A name
   discovered by a tool is still dropped when it is out of scope. Never add a
   third-party origin just because a certificate or CNAME pointed at it.
2. **Passive before active.** Passive sources and CT logs cost the target
   nothing. Active probes start only after names resolve.
3. **Alive gate.** Only endpoints that answered with an HTTP status in
   `200-500` feed later active stages. A dead or wildcard-only name costs one
   probe and never launches a crawl, parameter tool or validator.
4. **Bounded coverage and finite job time.** Every launching stage has an
   explicit input cap and finite wall-clock and stall timeouts (default 1800 s
   and 300 s).
   Crawl depth, deep-crawler URLs/runtime, directory wordlists and other
   fan-out controls are bounded; heavy stages use Warden's configured
   rate/thread ceilings. Daemon scope and rate caps still apply.
5. **Enumeration only.** No recon archetype contains sqlmap, ghauri, sstimap,
   commix, dalfox, crlfuzz, kxss, xss-chrome or nuclei. Exploitation runs only
   from the separate **Exploitation Only** workflow or the Web UI
   **Send to exploitation** action on an authorized parameterized URL. Every
   finding remains an unverified candidate until manual confirmation.
6. **Loop, don't staircase.** New SANs, tracking IDs, JavaScript routes,
   archive URLs and parameter names go back into the endpoint triage and
   parameter stages on the next pass.

## 2. Stage map

| # | Stage (archetype ID) | Tool | Input | Purpose |
|---|---|---|---|---|
| 1 | `asn` | `asnmap` | target | Network ranges for the organization (optional: needs API key) |
| 2 | `subdomains` | `subfinder` | target | Passive subdomain enumeration |
| 3 | `amass` | `amass` | target | Second passive source (bounded, non-recursive) |
| 4 | `assetfinder` | `assetfinder` | target | Third independent passive source |
| 5 | `ct` | `ctfr` | target | Certificate Transparency logs (crt.sh) independent of passive APIs |
| 6 | `permutations` | `alterx` | subdomains, assetfinder | Name permutations with a reviewed result limit of 100; CT feeds DNS directly so a partial CT provider cannot skip permutations |
| 7 | `dns` | `dnsx` | passive + CT + permutations + target | Resolve names before any active stage |
| 8 | `takeover` | `subzy` | resolved assets | Host-keyed takeover screening before expensive work (requires the HTTP meter) |
| 9 | `probe` | `httpx` | resolved assets + target | Alive gate, status, title, TLS, tech, ASN, body hash (200-500) |
| 10 | `tls` | `tlsx` | live URLs | Certificate and TLS metadata |
| 11 | `san` | `cero` | live hosts | Extract SAN hostnames from live TLS certificates |
| 12 | `ports` | `naabu` | live hosts | Top 1,000-port TCP connect scan with a bounded packet rate |
| 13 | `tech` | `whatweb` | live URLs | Application and server fingerprints (default aggression 3; 0.6.4 level 4 can hang) |
| 14 | `waf` | `wafw00f` | live URLs | WAF/CDN detection |
| 15 | `graphql` | `graphw00f` | live URLs | GraphQL endpoint fingerprinting |
| 16 | `tracking` | `tracking-relations` | live URLs | GA/GTM/Facebook Pixel IDs per page for same-owner correlation |
| 17 | `passive` | `waymore` | live hosts | Archived URLs with paging and rate-limit retries |
| 18 | `gau` | `gau` | live hosts | Archive URLs from Wayback, Common Crawl, OTX, URLScan |
| 19 | `waybackurls` | `waybackurls` | live hosts | Additional Wayback URL source |
| 20 | `urlfinder` | `urlfinder` | live hosts | Passive URL archive query |
| 21 | `crawl` | `katana` | live URLs | Bounded depth-3 crawl with JavaScript parsing and no unique filter |
| 22 | `gospider` | `gospider` | live URLs | Second crawler |
| 23 | `hakrawler` | `hakrawler` | live URLs | Third crawler |
| 24 | `deepjs` | `deep-crawler` | live URLs | Deep crawl for scripts and API routes (40 URLs and one minute, bounded concurrency; passive lookups and parameter sweep disabled) |
| 25 | `scripts` | `subjs` | probe, crawl, deepjs | Script URLs from live pages |
| 26 | `jslinks` | `linkfinder` | scripts and crawl outputs | Endpoints and routes inside JavaScript |
| 27 | `secrets` | `secretfinder` | scripts and crawl outputs | Secret-shaped finding candidates (redacted) |
| 28 | `quickdirs` | `ffuf` | live URLs | Fast 419-path `@quick-hits` canary pass on live HTTP origins |
| 29 | `dirs` | `ffuf` | live URLs | Bundled `@quick-hits` canary pass with autocalibration (one worker, live HTTP origins only) |
| 30 | `endpoints` | `url-triage` | all URL-producing stages | Normalize and deduplicate endpoints |
| 31 | `preparams` | `httpx` | endpoints | Ranked status pre-probe so parameter tools only see live URLs |
| 32 | `params` | `arjun` | preparams | Structured hidden-parameter discovery |
| 33 | `params2` | `x8` | preparams | Second parameter engine with a different inference model |
| 34 | `triage` | `url-triage` | URL stages + parameters | Parameter-only classification into attack buckets |
| 35 | `verify` | `httpx` | endpoints + params + params2 | Final active-status check |
| 36 | bucket stages | `url-triage` | triage | Manual review queues for every parameter bucket; no process launches |

## 3. Why these additions

- **CT logs + multiple passive sources.** Passive providers overlap but none is
  complete. CT logs catch certificates issued for hosts no API indexes. The
  archetype reads `subfinder`, `amass`, `assetfinder` and `ctfr` before
  resolution.
- **Takeover screening early.** A dangling CNAME is cheapest to find as soon as
  DNS settles, before spending crawl/content/parameter time. Subzy needs the
  loopback HTTP meter, so the stage is optional and is skipped with a readiness
  reason when metering is off.
- **SAN pivots.** `cero` reads live certificates and adds SAN names as assets.
  Out-of-scope SANs are filtered by the controller.
- **Tracking-ID correlation.** `tracking-relations` records GA/GTM/Pixel IDs on
  live pages, showing which hosts likely belong to the same organization
  without an external reverse-analytics API.
- **Canary content discovery.** The bundled 419-path `@quick-hits` list finds
  common admin, API, config, source-control, framework and cloud paths in a
  small number of requests. Deep Recon 2026 uses only this reviewed list for
  FFUF, with one worker on live HTTP origins. It never selects SecLists or a
  full wordlist automatically; add an explicit reviewed stage in a custom
  preset if an engagement needs a different list.
- **Two parameter engines.** Arjun and x8 use different probing models. Both
  only see URLs that passed the status pre-probe, because arjun aborts on base
  URLs that answer 4xx/5xx.
- **Exploitation stays separate.** Nuclei, sqlmap, ghauri, dalfox, sstimap,
  commix, crlfuzz, kxss and xss-chrome are not part of this recon graph. The
  **Exploitation Only** workflow (and the endpoint **Send to exploitation**
  action) runs selected exploitation tools against one parameterized URL with
  finite per-stage timeouts and explicit stage caps. xss-chrome keeps its
  finite default parameter and payload budgets (20 parameters and 60 payloads),
  framework-playbooks is bounded to 25 paths, and dalfox v2 keeps its headless
  verification step.
- **Validation stays matched.** SSRF, redirect, IDOR, traversal, XXE, NoSQL and
  generic queues stay manual. Exploitation results still require
  `candidate-verify` before they become findings.

## 4. Rate, scope and diff discipline

- Daemon scope checks and rate caps apply at `submit()` for every stage input,
  including values produced by earlier stages.
- The HTTP meter enforces per-host and global request caps, records request
  counts, and carries the shared proxy for adapters that need it (subzy, kxss,
  subjs, linkfinder, secretfinder).
- Body hashes from the probe and ASN/WAF metadata feed the continuous diff
  view when the same workflow is scheduled; a new run compares values and
  metadata against the previous snapshot.
- Save a private preset before launch when a target needs a tighter stage cap,
  job timeout or a reduced preparams scope. Presets keep the graph and limits
  explicit, so the operator knows exactly what will run. FFUF remains locked
  to `@quick-hits` with one worker even in an edited preset.

## 5. Sources

- Jason Haddix, *The Bug Hunters Methodology [Core] 2026* — wide-then-deep
  recon, the last 10%, hypothesis backlog, evidence discipline.
- NahamSec recon talks and streams — passive-first workflow, JavaScript and
  archive review, subdomain takeover triage.
- ProjectDiscovery (`subfinder`, `httpx`, `nuclei`, `tlsx`, `dnsx`, `katana`,
  `alterx`) — discovery-to-validation pipelines and template curation.
- reconFTW, BBOT, reNgine, Osmedeus and Trickest workflow definitions — stage
  ordering, multi-source discovery, alive gates and diffing.
- `EdOverflow/can-i-take-over-xyz` fingerprints — Subzy takeover checks.
- Warden's own `docs/tbhm-2026-deep-recon-enum-exploit.md` and
  `docs/haddix-methodology.md` — detailed field runbook and coverage record.
