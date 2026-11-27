# Profile workflow architecture

This document describes the web-first workflow layer added on top of Warden's
existing workspace, preset, pipeline and scheduling primitives.  It follows the
same safety model: a workflow is data, every stage is reviewed, and validation
results remain candidates until an operator verifies them.

## Model

```
Profile (workspace + daemon)
  └── Workflow binding (private metadata: preset name, mode, interval)
        └── Saved workflow preset (private JSON pipeline in PresetStore)
              └── Phases / stages / triage buckets / validation playbooks
```

- **Profile**: an existing Warden workspace. It owns its daemon, scope, data,
  candidate store and run history.
- **Workflow binding**: a small private record that says which saved preset is
  the current workflow for a profile and whether it is `oneshot` or
  `continuous`. Binding is not an execution grant; the selected daemon still
  revalidates scope, tools, caps and readiness on every action.
- **Workflow preset**: the existing `PresetStore` pipeline JSON. A preset may
  store a default target; loading it into the builder populates that target, and
  preview/run can use an explicit target override.
- **Mode**: one-shot runs use **Save + preview** / **Save + run**. Continuous
  profiles use **Schedule continuous**, which submits the same validated
  pipeline to `pipeline-schedule` and repeats it under the daemon.

The web console is the first surface. The CLI/TUI already expose the underlying
preset and scheduling commands; equivalent single-command archetype helpers are
future TUI work, not a separate engine.

## Four archetypes

The curated definitions live in `src/warden/workflow_archetypes.py` and are
served to the console at `/api/workflow-archetypes`.

### Haddix Deep Recon -> Exploit

A broad, Haddix-style baseline followed by parameter-bucket validation:

| Phase | Stages |
| --- | --- |
| Seeds, ASN and certificate metadata | `asnmap`, `subfinder`, `amass`, `assetfinder`, `alterx`, `dnsx`, `tlsx` |
| Ports, HTTP, technology and edge | `naabu`, `httpx` (Haddix preset + SHA-256 body hash), `whatweb`, `wafw00f`, `graphw00f` |
| Archive, crawl and JavaScript | `gau`, `waybackurls`, `urlfinder`, `katana`, `deep-crawler`, `subjs`, `linkfinder`, `secretfinder` |
| Directory and parameter discovery | `dirsearch` (`@quick-hits`), `url-triage` endpoints, `arjun` |
| Normalise, deduplicate and classify | `url-triage` by parameter signature |
| Manual review queues | `ssrf`, `redirect`, `generic`, `idor`, `traversal`, `xxe` and `nosql` bucket views |
| Bucket-matched validation | bucket triage -> `sqlmap`, `dalfox`, `sstimap`, `commix`, `crlfuzz` |

`dirsearch` requires a wordlist. The template uses the bundled `@quick-hits`
selection, so the default does not depend on a SecLists checkout. Replace it
with `@common` in the builder if the larger list is installed. Readiness and
preview report any missing wordlist rather than silently dropping the stage.

### Haddix Application Deep Dive

The deep half of the methodology for **one authorized application**, rather
than a whole apex:

```
httpx -> tlsx + whatweb + wafw00f + graphw00f
  -> katana + deep-crawler
  -> subjs -> linkfinder + secretfinder
  -> dirsearch (@quick-hits)
  -> url-triage endpoints -> arjun
  -> url-triage parameter signatures
  -> manual queues + bounded validation
```

Use an application URL (not a bare apex) and the authorized authentication
profile for the app. `secretfinder` emits a `finding_candidate`; it does not
prove a secret is live or exploitable. The IDOR, SSRF, open-redirect, generic,
traversal, XXE and NoSQL buckets are manual review queues. The automatic
stages are capped and still require `candidate-verify`.

The application workflow deliberately excludes `subfinder`, `asnmap`, `amass`,
`assetfinder`, `alterx`, ports and TLS-wide discovery. Those belong to the
wide workflow; mixing them into a single-app run hides the app's real attack
surface behind unrelated assets.

### Quick URLs -> Inject

A deliberately smaller chain for a profile that does not want broad discovery:

```
gau + katana + deep-crawler
  -> whatweb
  -> url-triage endpoints
  -> arjun
  -> url-triage parameter signatures
  -> bucket triage -> sqlmap / dalfox / sstimap / commix
```

No subdomain brute force, ASN, ports or directory enumeration runs unless the
operator adds those stages in the builder. It also exposes the non-template
parameter buckets as manual review queues and includes the CRLF validation
stage when `crlfuzz` is ready.

### Continuous Asset Monitor

A recon-only workflow intended for a separate 24/7 profile:

```
asnmap + subfinder + dnsx + httpx
  -> gau + katana + deep-crawler
  -> whatweb
  -> url-triage parameters
```

It never launches validation. The operator schedules it with an interval; the
daemon repeats the same pipeline and attaches `last_diff` to the schedule view.
The diff has two dimensions:

- **Value set**: new and removed subdomains, URLs and CIDR assets.
- **Same-URL metadata**: changed SHA-256 body hash, ASN, or WAF/CDN label when
  HTTPX emitted them (`body_hash: true`, and the Haddix preset's `-asn`).

When the existing notifier is enabled, `pipeline_schedule_diff` uses the same
opt-in channel as monitor diffs, with query values stripped. A changed body at
the same JavaScript URL is therefore visible as `~changed`; a new URL is visible
as `+added`. The digest is recorded by the HTTPX job, so Warden never performs
an extra fetch outside the scheduled job.

## Triage buckets

`src/warden/triage.py` classifies parameter names deterministically. Buckets are
routing hints only; they do not claim a vulnerability.

| Bucket | Example signals | Default playbook |
| --- | --- | --- |
| `sqli` | `id`, `item`, `product`, `page`, `order`, `limit` | `sqlmap` (or `ghauri`) |
| `xss` | `q`, `search`, `name`, `message`, `comment` | `dalfox` |
| `ssrf` | `url`, `uri`, `target`, `webhook`, `image` | reviewed Nuclei SSRF templates (not prefilled) |
| `redirect` | `redirect`, `return`, `next`, `dest`, `continue` | reviewed Nuclei redirect templates (not prefilled) |
| `idor` | `id`, `account_id`, `user_id`, `order_id`, `invoice_id`, `tenant_id` | manual two-identity review; no IDOR scanner is claimed |
| `ssti` | `template`, `view`, `theme`, `render` | `sstimap` |
| `cmdi` | `cmd`, `command`, `exec`, `shell`, `ping` | `commix` |
| `crlf` | `url`, `redirect`, `next`, `header` | `crlfuzz` |
| `generic` | any other parameter-bearing URL | reviewed Nuclei DAST templates (not prefilled) |

A URL can be in several buckets (for example `url=` is both SSRF and open
redirect, and `id=` is both SQLi and IDOR). A `url-triage` stage accepts
`bucket` plus `unique` and `params_only`; for example:

```json
{"unique":"param","params_only":true,"bucket":"sqli"}
```

The stage's run view includes `bucket_counts`, `bucket_filtered` and samples.
No bucket stage sends traffic; it only keeps a subset of already discovered
parameter URLs. The IDOR, SSRF, open-redirect, generic, traversal, XXE and
NoSQL buckets are manual-review handoffs: they have no automatic validator.
SSRF, open redirect and generic Nuclei playbooks are shown in the archetype
metadata but are intentionally not prefilled because they require an explicitly
reviewed local template directory. CRLF has a reviewed `crlfuzz` stage; it is
still a candidate until manually verified.

## Web console flow

1. Open **Workflows**.
2. Pick a **Profile workflow archetype** and click **Load**.
3. Enter or confirm the target seed, caps, timeout, mode and interval.
4. Review the phase-labelled stage table and remove any stage that is not
   needed; add custom stages with the existing builder.
5. **Save + preview** to validate the graph without launching it.
6. **Save + run** for a one-shot profile.
7. **Bind to current profile** to remember this preset and mode.
8. **Schedule continuous** to repeat it under the selected daemon. The scheduled
   table shows state, last run, `+added` / `-removed` values and the same-URL
   `~changed` count; **Stop** cancels it.
9. Load a bound workflow later with **Load bound workflow**.
10. In **Results**, captured screenshots appear in the **Visual triage** gallery
    when HTTPX's **Capture headless screenshots** control was enabled. The
    gallery is served by the authenticated loopback console and is not public.

The profile selector is the existing workspace selector. Switching profiles
loads that profile's binding and schedules; it does not copy another profile's
scope, candidates or results.

## API additions

| Route / action | Purpose |
| --- | --- |
| `GET /api/workflow-archetypes` | Curated templates and phase/playbook metadata |
| `GET /api/workflow-bindings` | All bindings, or `?profile=NAME` |
| `GET /api/workflow-binding?profile=NAME` | One profile binding |
| `POST action=workflow-bind` | Save `profile`, `preset`, `mode`, `interval` |
| `POST action=workflow-unbind` | Remove one profile binding |
| `GET /api/screenshot?path=JOB/FILE` | Authenticated screenshot bytes for the gallery |
| `GET /api/pipeline-schedules` | Existing daemon schedule list |
| `POST action=pipeline-schedule` | Schedule a validated pipeline |
| `POST action=pipeline-unschedule` | Stop one schedule |

Bindings are stored atomically in a private `workflow-bindings.json` under
Warden's data root (owner-only mode, 64 KB cap). They contain no target,
credentials or results. A binding to a missing or malformed preset is rejected
at bind time.

## Safety invariants

- Loading an archetype, binding, previewing or opening the schedule table never
  launches a job.
- Scope, authorization, HTTP rate caps, per-host caps, tool readiness and
  argument validation are enforced by the daemon on every run and every
  scheduled tick.
- Validation tools still receive only parameter-bearing URLs where their
  adapters require it.
- A finding or technology observation is never promoted automatically; manual
  verification remains mandatory.
- Continuous validation is opt-in. The continuous archetype is recon-only.
- No arbitrary downloaded workflow command is evaluated.
