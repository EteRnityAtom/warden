# Haddix methodology coverage

This is the working map from the Haddix wide-then-deep methodology to Warden's
reviewed adapters, workflows and safety model. It is deliberately a coverage
record, not a claim that Warden reproduces every external service or script.

## Implemented in this pass

### 1. HTTPX wide-probe preset

`httpx` now has a structured **Haddix wide-probe preset** control. When enabled
it runs the reviewed base probe with:

```text
-sc -title -cl -server -asn -location -fr -pa
-ports 80,8080,443,8443,4443,8888 -random-agent -t 15
```

The target remains the single scoped URL/host. `-pa` probes addresses already
resolved for that host; it does not add a new scope entry. The preset is opt-in,
so existing probes keep their previous behavior.

Two related controls are separate:

- **Record SHA-256 body hash** adds `-hash sha256`.
- **Capture headless screenshots** adds `-ss -esb -ehb`.

The body hash is used by monitor/schedule diffs. The screenshot path is copied
out of the disposable job workspace into Warden's private data directory and is
served through the authenticated `/api/screenshot` route. It requires a working
Chrome/Chromium runtime; a missing browser is an explicit job failure, not a
silent skip. Capture is native-only: Warden rejects `-ss` on a metered job because
the headless browser's page subrequests would bypass the loopback meter. The
browser may also load page assets (fonts, scripts, images) from third-party
origins; only enable capture where those asset fetches are in scope, or run it
behind a scoped proxy. Warden does not claim the browser is a scoped crawler.

### 2. Bundled quick-hits wordlist

`@quick-hits` resolves to a bundled 419-path canary wordlist across
administration, API, configuration, source-control, framework, cloud and
object-reference categories. It is available without a SecLists checkout and is
listed with the other wordlists in the console/API.

Use it in a wordlist field:

```text
@quick-hits
```

SecLists-backed names (`@common`, etc.) still report a missing prerequisite when
SecLists is absent.

### 3. Attack buckets, including IDOR

`url-triage` classifies parameter names into deterministic routing buckets:

| Bucket | Example names | Handoff |
| --- | --- | --- |
| `sqli` | `id`, `item`, `product`, `order`, HUNT-style `author`, `ticket`, `view` | `sqlmap` / `ghauri` |
| `xss` | `q`, `search`, `name`, `message`, `comment` | `dalfox` |
| `ssrf` | `url`, `target`, `webhook`, `image`, `proxy` | reviewed Nuclei templates; not prefilled |
| `redirect` | `redirect`, `return`, `next`, `dest`, `continue` | reviewed Nuclei templates; not prefilled |
| `idor` | `id`, `account_id`, `user_id`, `order_id`, `tenant_id`, `document_id` | manual two-identity review; no automatic scanner |
| `ssti` | `template`, `view`, `theme`, `render` | `sstimap` |
| `cmdi` | `cmd`, `exec`, `shell`, `ping` | `commix` |
| `crlf` | `url`, `redirect`, `next`, `header` | `crlfuzz` |
| `generic` | any other parameter-bearing URL | reviewed Nuclei DAST; not prefilled |

A URL can belong to multiple buckets. The stage accepts `bucket`, `unique` and
`params_only`, and reports counts, filtered counts and samples. IDOR is a
routing hint and a manual-review queue, not a vulnerability claim.

### 4. Same-URL change dimensions

Continuous monitors and scheduled workflows now compare:

- the set of candidate values (`+added` / `-removed`), and
- reviewed metadata for a value that still exists (`~changed`): SHA-256 body
  hash, ASN label, or WAF/CDN label.

The body hash is produced by the HTTPX job. Warden does not fetch JavaScript or
HTML outside the job to compute a diff. ASN labels come from HTTPX's `-asn`
output, included in the Haddix preset. `asnmap` answers with network ranges, so
its rows are retained as canonical CIDR assets and only inside a CIDR scope
rule that covers the whole range; a range is never treated as a host. This
catches a changed JavaScript body at the same URL and a changed network owner,
not just a new URL.

The existing notifier receives `monitor_diff` and `pipeline_schedule_diff` on
its explicit opt-in channel; query values are stripped.

### 5. WAF/CDN tagging

HTTPX's `cdn_name` and WAF tool records are retained as display metadata on a
candidate and in the host surface view. The reviewed `httpx-waf` adapter runs
the same probe as `httpx` against the TBHM build of that fork, which names the
WAF behind a 403; Warden keeps that label as host metadata and never as a
finding. This is **tagging**, not a definitive WAF-403 versus application-403
classifier: the fork answers `App` when no signature matched, and that
fallback is discarded in favour of `cdn_name`.

### 6. TBHM 2026 Core snapshot and toolkit sources

Three tools from that toolkit are reviewed adapters. Each reads a local data
set the operator supplies, or reads its own build's behaviour; none bundles or
fetches a database.

- `openintel-subs` reads the operator's OpenINTEL `subs.db` snapshot through a
  bundled read-only reader (`domains(domain, sub)`); every in-scope name is an
  asset candidate, and the file is opened read-only and never written.
- `dmarc-recon` resolves `_dmarc.<domain>`, then reverse-looks the report
  addresses up in a local SQLite file. Both shapes are read: Warden's own
  `domains(domain, rua)` builder output and the toolkit's
  `dmarc_records(..., rua, ruf, ...)` with `mailto:` address lists; a table is
  detected when it is not named.
- `httpx-waf` is the TBHM fork of HTTPX, driven by the reviewed `httpx` argv
  plus `-title`, which is what enables its 403 WAF fingerprint. Its rows are
  ordinary endpoint candidates with a WAF label, never findings.

## Existing coverage confirmed

These were already present and remain the main wide/deep chain:

- `asnmap`, `amass` intel, `subfinder`/`assetfinder` passive sources
- `puredns`, `shuffledns`, `dnsgen`, `alterx`
- `dnsx`, `naabu`, `nmap`, `masscan`, `tlsx`, `cero`, `ctfr`
- `httpx`, `whatweb`, `wafw00f`, `nomore403`
- `gau`, `waybackurls`, `waymore`, `urlfinder`
- `katana`, `gospider`, `hakrawler`, `deep-crawler`
- `jsluice`, `linkfinder`, `subjs`, `secretfinder`
- `ffuf`, `feroxbuster`, `dirsearch`, `gobuster`
- `arjun`, `x8`
- `subzy`, `subjack`, `subdominator`
- `dalfox`, `sqlmap`, `ghauri`, `sstimap`, `commix`
- `nuclei` with local reviewed templates
- SSWLR anomaly fields, coverage records, drift/monitor primitives

The Haddix deep archetype opts the probe into the preset and body hash, adds
the multi-source/permutation and JavaScript discovery stages, exposes manual
review buckets for IDOR/SSRF/redirect/generic/traversal/XXE/NoSQL, adds the
CRLF validator, and keeps the existing scope/rate/manual-verification gates.
`gau` and `urlfinder` consume the live probe output, never the raw permutation
seeds, so archive queries are not spent on NXDOMAIN hosts. The separate
`waybackurls` stage was retired: its v0.1.0 build checks neither the HTTP
status nor the JSON decode, so archive.org's 429 returns an empty result with
exit 0, and `gau` already queries Wayback.
The permutation stage expands at most 10 seeds and DNS validates at most 1000
names: the full seed set expanded into ~74k permutations on a 127-host target,
which filled the candidate buffer before the probe stage and queued hours of
DNS work. `naabu` runs a connect scan by default (SYN finds nothing under WSL
mirrored networking); pass `scan_type: syn` where raw sockets are reachable.
`asnmap` is optional in the archetype, so an unreachable ASNmap API does not
fail the run.
The separate **Haddix Application Deep Dive** archetype applies the deep half
of the loop to one authorized application without running apex discovery.

**Deep Recon 2026 (Research-Backed)** (`deep-recon-2026`) is the extended
full-surface archetype. On top of the Haddix chain it adds CT-log discovery
(`ctfr`), takeover screening (`subzy`), certificate SAN scraping (`cero`),
tracking-ID correlation (`tracking-relations`), two bounded `@quick-hits` FFUF
canary passes and a second parameter engine (`x8`).
It is enumeration-only: exploitation tools live in the separate **Exploitation
Only** workflow or the endpoint **Send to exploitation** action. Optional stages
skip with a readiness reason when their tool is not ready. See
[recon-2026-methodology.md](recon-2026-methodology.md) for the stage map and
sources.

## Deliberately not implemented here

These need an external API, a separate data set, a browser/runtime dependency,
or a reviewed template collection:

- M365 tenant interrogation, reverse WHOIS/Whoxy, Shodan/shosubgo,
  credential-leak providers, ad/analytics relationships, and `ip.thc.org`
  offline data.
- Crunchbase/Aleph acquisitions and mobile APK analysis.
- Hosted DMARC-report providers, reverse-WHOIS and other key-bearing provider
  plugins. `dmarc-recon` makes its own `_dmarc.<domain>` query and reverse-
  looks the report address in the operator's local database; the custom-tool
  mechanism can host a local executable, but no provider is enabled by
  default.
- Child/related-ASN expansion beyond what the selected source returns, and
  cert-SAN harvesting over arbitrary CIDRs. Those are separate seed-expansion
  changes, not a preset flag.
- `gowitness`-specific SQLite report serving. The gallery uses HTTPX's
  screenshot path, avoiding a second headless-browser adapter and a second
  unverified report database.

No external tool is silently replaced by a demo or a stub. A missing
prerequisite is reported by readiness/preview.

## Operational use

```text
Workflows -> Haddix Deep Recon -> Load
  review target/caps
  Save + preview
  Save + run
```

For the wider research-backed chain, load **Deep Recon 2026 (Research-Backed)**.
It keeps broad enumeration coverage inside explicit per-stage caps, finite
wall-clock and stall timeouts, bounded crawl depth, bounded deep-crawler work
(40 URLs and one minute) and the bundled `@quick-hits` FFUF canary list with one
worker on live HTTP hosts. Scope and daemon rate caps still apply; edit the
preset if an engagement needs a different budget. Review the preview; a tool
that is not ready is reported or skipped with its reason.

For one application, load **Haddix Application Deep Dive** instead. Use its
authorized application URL and auth profile; remove any stage whose tool or
data source is not approved for the engagement. Review the JavaScript/secret
results and the manual queues. For an approved parameterized URL, use the
endpoint **Send to exploitation** action or the separate **Exploitation Only**
workflow to run selected exploitation tools with finite per-stage timeouts and
explicit stage caps.

For continuous monitoring, use a separate profile, select **Continuous Asset
Monitor**, enable **Schedule continuous**, and keep auto-exploitation off. The
archetype is recon-only.

For visual triage, enable **Capture headless screenshots** on the HTTPX stage and
open **Results -> Visual triage**. Screenshots are local and authenticated; they
are not included in exports or notifications.

For an IDOR review, run the deep or quick archetype, inspect the `idor` bucket in
run progress, then test the same object reference with two authorized identities
using the existing profile/Repeater workflow. Warden does not automate that
comparison.

## Verification contract

The additions are covered by local tests for argv construction, wordlist
resolution/count, bucket classification, metadata comparison, screenshot path
containment and the web gallery contract. These tests do not launch HTTPX,
Chrome or a target. A live screenshot test requires a browser runtime and an
authorized lab URL.
