# Local web operator console and API

The CLI/TUI remain the primary operator clients. The web console is an optional
local client for the same daemon, with launch controls, workspace selection,
presets, monitoring, candidate triage, coverage/evidence and explicit save/export.
It can change state and is not read-only. It is a local operator session, not a
remote multi-user service or a separate authorization boundary between teammates.

```bash
bash warden.sh web --help
bash warden.sh web --port 8765
```

Open the printed URL. The server binds only loopback addresses; it rejects
unexpected Host/port and cross-origin mutation requests. It uses no external web
assets. The token authorizes the operator actions available to the local Warden
account. Do not expose the console through a public listener or tunnel.

The initial URL token is removed from the browser address bar. Authenticated HTML
sets an HttpOnly/SameSite=Strict cookie and a token bootstrap meta element, so a
normal reload still supports token-header actions. Tokens are not saved in local
storage. Switching workspaces rotates the token and cookie, clears drafts/views,
and discards stale responses. Another old tab must reload after a switch.

## Tool options

Choose a tool to load the selected daemon's `tool-schema`. Structured controls
use the same option metadata as the TUI: integers, choices, paths, booleans and
native/exact arguments. Blank uses defaults; boolean controls can explicitly
override a true default with No. Advanced JSON is optional; conflicting values
in JSON and a structured field are rejected. Native text remains tool syntax,
with quoted values preserved. Preparation displays argv/readiness without
launching a process. Tool availability and validation remain daemon decisions.

Per-tool saved defaults are stored in the operator's private
`<data-root>/tool_defaults` directory and exposed as
`GET /api/tool-defaults?tool=NAME` plus local actions
`tool-default-save`/`tool-default-remove`. The TUI options dialog pre-fills them
and has **Save as default**; the web Launch panel has Load/Save/Clear default
buttons. A default only pre-fills a form: scope and argv limits still validate
every launch, and prepare, single runs, workflow stages and the `readiness`
report all merge the defaults, so a tool whose required option comes from its
saved default shows as launchable in the Tools deck. The Run button in the web
console now prepares
first and sends the returned plan receipt, so setting a flag in the form cannot
silently run a different command.

Custom tools saved while the console is open appear through the daemon's current
registry; a web-process restart is unnecessary. Presets can refer to a tool known
only by the selected daemon. Preview/run recheck its availability before work.
Relative known file options are resolved against an imported workflow file;
unknown custom path options and paths inside raw arguments should be absolute.

## OSINT crawler and IP rotator

The left **OSINT crawler** module is a separate daemon producer, not a view over
candidates. It starts as soon as a recon job produces its first in-scope
observation, begins at that job's target, and adds the job's discovered URLs
when it succeeds. It is a bounded GET-only crawler; it follows
same-registrable-domain links, skips sensitive-looking paths and re-checks scope
on every redirect. Every fetch shares the daemon's global/host rate governor, so
a paused scheduler also pauses the crawler. Extracted emails,
phone numbers, postal addresses, social profiles, documents and cloud buckets are
stored with the source page and hit count. The crawler starts automatically in
auto mode and can be stopped or restarted from the console. `/api/osint` returns
status, page/queue/error counters and bounded rows; `osint-scan` queues one
target and `osint-clear` removes extracted records without touching jobs or
candidates. Each fetched host's best HTTP status and page count are retained;
results archives persist them in `osint_hosts`, and session import/resume
restores them. A live host with no numeric probe code is shown as `LIVE` with
`status not recorded` rather than a guessed status. Extraction is heuristic and
never proves identity or ownership.

The top bar and **IP rotator** page control a live egress pool built from the
configured public GitHub lists (twelve repositories, including TheSpeedX,
monosans, proxifly, vakhov and jetkai). Every candidate is checked through the
proxy itself and must return a valid global exit IP before it enters the pool;
dead entries are counted and discarded. The daemon starts and stops the
harvester on request and revalidates on a timer.

Rotation is performed by [mubeng](https://github.com/mubeng/mubeng), installed
by `bash warden.sh setup --profile extended` (pinned `v0.23.0`). Warden writes the validated pool
to a private `proxies.txt` and launches
`mubeng -a 127.0.0.1:<port> -f proxies.txt -r 1 -m random -t 30s
--rotate-on-error --max-errors 3 --watch`. The listener is loopback-only and
rotates the upstream proxy per request; a revalidation rewrites the watched file
instead of restarting the listener. If mubeng is missing or the listener cannot
start, the rotator reports `failed` with the reason and no job is assigned a
proxy.

A job opts in with `options.rotate_ip: true` (or the **Route this job through the
live IP rotator** checkbox). Metered jobs get two egress routes: plain `http://`
requests use the loopback mubeng gateway, while `https://` requests use one
validated pool proxy for the run. Native jobs always receive only the validated
proxy. Retries keep both assigned routes, and a stopped rotator is never used.
Scope and rate limits still apply.

mubeng's HTTPS path uses goproxy TLS interception, disables upstream certificate
verification, and its ephemeral CA is rejected by OpenSSL clients. Warden
therefore never sends HTTPS through the gateway; that keeps end-to-end TLS
verification for rotated HTTPS. The console states the split next to the gateway
and on the opt-in control. Public proxies remain untrusted infrastructure: use
rotation only for authorized, low-sensitivity recon. `/api/iprotator` exposes
the gateway's state, pid, listen port, rotation policy, binary/version, last
probed exit IP, HTTPS egress policy, restart count and private log path in
addition to the source and pool tables.

## Workspace controls

The header chooses a profile and supports New, Start and Delete. Each managed
workspace owns a separate daemon, socket, jobs, candidates and data directory.
New creates a daemon; it launches no scans. Tool checking/installation is a
separate explicit checkbox. Scope filtering can be enabled for the new session.

Delete first inspects the current workspace record and displays a confirmation.
An unsaved managed session needs a save path or explicit discard. Registration is
removed and files are retained under the workspace root's `.deleted` archive.
A stale confirmation is rejected. Deleting an external connection removes its
shortcut only; that daemon and its results continue. If preference persistence
fails, the result reports a warning rather than claiming permanent removal.
Deleting the last profile leaves New available. Closing the browser/web server
does not stop completed managed startups. Use explicit Stop/Delete operations.

Job/run Stop requests remain available while other actions are working. Competing
workspace lifecycle actions return a busy error instead of blocking every HTTP
worker. Reads and actions bind to the socket selected at authorization time;
an in-flight action is never redirected to a newly selected workspace. Action
logs are filtered to their originating workspace.

## REST contract

All API reads require `X-Warden-Token`, the initial query token, or the console's
cookie. Mutations require the token header; a cookie alone is insufficient.
POST bodies use `application/json`, are limited to 1 MiB, and use an explicit
action allowlist. This API is for local automation as well as the browser.
It does not accept arbitrary IPC commands or evaluate shell text.

```bash
# Supply the current console token in the shell, not in a shared report.
read -rs WARDEN_WEB_TOKEN
echo
curl --fail -sS -H "X-Warden-Token: $WARDEN_WEB_TOKEN" \
  http://127.0.0.1:8765/api/status
curl --fail -sS -H "X-Warden-Token: $WARDEN_WEB_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"action":"prepare","tool":"httpx","target":"http://127.0.0.1:8000/","options":{}}' \
  http://127.0.0.1:8765/api/action
unset WARDEN_WEB_TOKEN
```

Reads return the selected daemon's result directly. Successful actions return
`{ok:true, action, result}`. A context change also returns `session_token` and
updates the cookie; automation must use the new token for subsequent requests.
Errors use a non-2xx status and `{error:...}`. Preview validity is represented by
`result.valid`; HTTP success alone does not mean that a tool is ready.

| GET route | Purpose / principal query fields |
| --- | --- |
| `/api/status` | Daemon identity (served socket path and data root), mode, limits, capabilities and command catalog |
| `/api/workspaces` | Profiles, selection, ownership/state and busy indicator |
| `/api/tools`, `/api/tool-schema?tool=NAME` | Readiness/custom definitions and typed option schema |
| `/api/custom-tool?name=NAME` | Current daemon's custom definition as YAML text |
| `/api/jobs?limit=200` | Recent job IDs, PIDs and state |
| `/api/job-output?job=ID&offset=0` | Bounded captured report page |
| `/api/candidates?offset=0&limit=100&kind=endpoint&params_only=1&scripts=1` | Candidate slice and paging information; `scripts=1` keeps `.js`, `.mjs` and `.cjs` URLs for the JavaScript & secrets view |
| `/api/candidate?index=N` | One candidate |
| `/api/surface?limit=1000` | Host summary, endpoint/parameter edges and bounded technology/ASN/WAF fingerprints (asset/service/endpoint/finding counts, samples, priority heuristic) |
| `/api/osint?kind=email&search=TEXT&limit=200` | OSINT crawler status and extracted contact/public-detail rows with source pages |
| `/api/iprotator?limit=200` | Rotation state, mubeng gateway status, source-repository results and the validated live proxy pool |
| `/api/screenshot?path=JOB/FILE` | One authenticated, contained screenshot captured by HTTPX `-ss` |
| `/api/runs`, `/api/run-progress?run=ID`, `/api/resume-plan?run=ID` | Workflow runs, observed stage/job progress, and the read-only durable resume plan (`fresh_budget=1`, `retry_failed=1` and an optional `timeout=SECONDS` budget override) |
| `/api/checkpoint-runs?limit=100` | Bounded read-only index of durable checkpoint runs, including runs no longer present in live daemon memory; opening one never resumes it |
| `/api/monitors`, `/api/events?limit=80` | Monitoring state and recent events |
| `/api/status` | Includes `schedules`; recurring pipelines are exposed through the CLI/TUI/IPC and web schedule controls |
| `/api/coverage?target=HOST` | Coverage categories/status |
| `/api/evidence?job=ID`, `/api/evidence-item?id=ID` | Redacted captured evidence summaries/details |
| `/api/presets`, `/api/preset?name=NAME`, `/api/recipes` | Explicit workflow definitions |
| `/api/wordlists?search=TEXT&limit=50` | Wordlist registry |
| `/api/param-catalog` | Read-only local query-parameter/extension catalog with source attribution |
| `/api/param-attacks` | Read-only PortSwigger-derived parameter-attack detection/validation playbooks |
| `/api/tool-compatibility` | All-pairs contract-shape matrix for registered adapters; no traffic |
| `/api/audit` | Bounded action log for the selected socket |

| POST action group | Action names and key fields |
| --- | --- |
| Tool execution | `prepare`, `run`, `smoke`: tool, target, options, native; smoke also expected |
| Cancellation | `stop-job` / `fix`: job; `stop-run`: run |
| Run records | `checkpoint-run-delete`: run (stop it first; removes the durable resume checkpoint and live history entry, not candidates, evidence or reports) |
| Resume | `resume-run`: run, `fresh_budget`, optional `timeout` (fresh budget seconds) |
| Scheduling | `pause`, `resume`, `set-parallel`; `monitor-start` / `monitor-stop` |
| OSINT / rotation | `osint-start`, `osint-stop`, `osint-scan` (optional target), `osint-clear`; `iprotator-start`, `iprotator-stop`, `iprotator-refresh` |
| Workflows | `run-recipe`, `run-pipeline`, `pipeline-preview`, `run-dag` |
| Presets | `preset-save` (name, spec or path, overwrite), `preset-remove`, `preset-preview`, `preset-run` (name, optional target) |
| Workspaces | `workspace-new`, `workspace-switch`, `workspace-start`, `workspace-inspect-delete`, `workspace-delete` (name, revision, optional save_path/discard) |
| Data | `save`, `export` (NDJSON/CSV/Markdown/HTML/SARIF), `ingest`, `diff` |
| Candidate review | `candidate-handoff`, `candidate-verify` (index, proof), `candidate-burp` (index, approved) |
| Evidence/coverage context | `coverage-mark`; reads above expose evidence without promoting findings |
| Tool definitions | `custom-tool-save`, `custom-tool-remove`, `custom-tool-install`, `custom-tool-reload` |
| Identities/settings | `profile-add`, `profile-remove`, `key-set`, `key-remove`, `notify-enable` |
| Alternate inputs | `run-source`, `run-urls` |
| Integrations | `attach` (tool, path, target), `attach-bbot`, `launch-bbot` (target, profile, timeout, rate, `keep_raw`, `skip_keyless`), `bbot-raw-prune`, `trickest-inspect`, `run-trickest` |

The precise mapping is in `web.ACTION_COMMANDS` / `GET_COMMANDS`; the daemon
advertises `status.commands`. Tests compare that catalog with its real dispatcher
and exercise each direct web mapping. Local workspace/preset actions are listed
separately because they also perform local storage/lifecycle operations.

`/api/resume-plan` is strictly read-only. It exposes interrupted/checkpointed runs that may no longer be in the live run history, their pending or interrupted inputs, restart actions and blockers. It never launches work and is separate from the scheduler `resume` action, which only unpauses new launches; the plan always reports `auto_resume: false` and `requires_confirmation: true`.

The plan estimates restart cost from checkpoint history: each restart stage reports `estimated_seconds` and `estimate_samples` (the median of recent successful durations for that tool; killed and failed stages are censored by their deadline and excluded). Run-level fields are `budget_seconds`, `estimated_seconds` (serial total), `critical_path_seconds` (longest dependency chain), `estimate_samples`, `unestimated_nodes`, and `fits_budget`. `fits_budget` is `true` only when every restart stage has history and the serial total fits; `false` when even the critical path exceeds the budget; `null` when history is incomplete or only concurrency could make it fit. Pass `timeout=SECONDS` to project a larger fresh budget, and the same value to `resume-run` to launch with it.

`/api/status` also reports `output_line_cap`, the total stdout/stderr line budget for each native job. Both `--max-candidates` and `--max-output-lines` default to `0` (unlimited); a positive value restores an explicit cap. Reaching a positive output cap stops the producer and records `output_capped` on the job. The Jobs page and run-detail stage cards label capped jobs `output truncated` and keep the cap reason in the state tooltip.

Recurring pipeline schedules are available through the CLI, TUI and daemon IPC
(`pipeline-schedule`, `pipeline-schedules`, `pipeline-unschedule`). They are not
exposed as a web action in this round; `/api/status` reports their count.

## Tool deck and surface map

`/api/tools` returns `custom`, `readiness` and `groups`. Groups are the prepared
tool deck (`asset-discovery`, `enumeration`, `candidate-testing`, `cloud`,
`pipeline`, `custom`, `other`) and each row keeps the selected daemon's readiness
reasons. Clicking a deck card only loads that tool's structured `tool-schema`; it
does not create a job. Candidate-testing cards are the validation adapters
(sqlmap, dalfox, commix, sstimap, ghauri, crlfuzz and similar); Warden still does
not chain exploitation or auto-confirm a candidate. The console's **Workflows**
module also exposes a guided picker backed by the same `url-params` recipe; it
passes only the checked tools and the recipe filters the validation handoff to
endpoints with named query parameters. The `deep-crawler` readiness row runs the local Go crawl bridge and emits endpoint/parameter candidates through the normal
scope gate. `httpx` requests technology detection by default (`-td`) and the
optional `whatweb` stage adds page-level fingerprints from crawled endpoints.

A card that is not ready here -- not installed, or deliberately guarded with a
`blocked_reason` such as `kiterunner` or `smuggler` -- offers **attach**: run the
tool outside Warden and tail its output file as a read-only job (`POST
/api/action` with action `attach` and `tool`, `path`, `target`; CLI `warden
attach TOOL PATH TARGET`). Every line is parsed through that tool's own adapter,
the same parser its subprocess output would use, so each result becomes a
normal, scope-gated candidate. Nothing executes the tool or the file, and the
file is never modified. Plain text, JSON lines and NDJSON all work because the
adapter decides, not the file extension. Reusing, truncating or replacing the
file restarts the tail from the start and records `attach_reopened`; the BBOT
flow keeps its historical `bbot_reopened` event name. The file must already
exist when the job starts.

`/api/surface` is served from one cached snapshot per daemon (rebuilt at most
every 60 seconds). The snapshot keeps every subdomain row as a compact record
so an arbitrary search is exact, but only the same capped host, endpoint,
technology and domain windows described below -- caching those tables in full is
what made a large campaign's snapshot grow to gigabytes.

`/api/surface` derives host rows from candidates only: assets, services,
endpoints, finding candidates, distinct parameter names, up to five samples and a
count-based priority heuristic (findings ×10, services ×3, endpoints ×2, assets
×1). Each host has a deduplicated `technologies` list; `endpoints` returns up to
500 normalised endpoint rows with their host, query parameter names and that
page's `technologies`, so a PHP login page and a React/Angular dashboard remain
distinct. The top-level `technologies` rows repeat the URL-scoped fingerprints
for the Results table (up to 1000, with a `technologies_truncated` flag). The
score and edges are triage hints, not an ROI model, confidence score or
verification. Technology names/versions are tool observations, not CVE
confirmations; the console links each row to an NVD search and Exploit-DB
search. No DNS or traffic is performed by `/api/surface`.

The same response keeps domain inventory separate from the host explorer:
`domains` rolls up each registrable domain (host count, strict child count,
assets, services, endpoints, findings and distinct technologies) while
`subdomains` contains only strict child hosts with their parent `domain`. The
arrays are capped at 500 and 1000 rows with `domains_total`/`subdomains_total`
and truncation flags. Grouping uses a local common-suffix table, not DNS or a
remote public-suffix lookup; IPs and single-label hosts stay in `hosts` only.

`subdomains` is live-only: a strict child appears only when a probe or crawl
recorded a 2xx-5xx HTTP status for that host. Rows for hosts that never answered
are not surface and are reported as `subdomains_hidden`; they are not searchable
from this view. Domain rollups use the same live-only inventory, so a domain
with only dead children disappears from `domains` and its per-domain
`subdomains` count matches the child list exactly.

## Database and retention

`GET /api/db` reports the daemon's candidate log (path, on-disk bytes, row total
and per-kind counts), the candidate/parameter surface counts, the periodic
results archive (path, size, state, saves) and `auto_prune`, the last automatic
scan (time, rows removed, covered hosts) or `null`. The automatic record is
stored in the candidate log, so it survives a daemon restart.
It is read-only.

Two actions manage the store from the console:

* `db-prune` scans the candidate log and deletes assets, services and endpoints
  whose host has no 2xx-5xx HTTP status from a probe or the OSINT crawler.
  Verified finding candidates are kept. The surface cache and dedupe indexes are
  reset and the SQLite file is vacuumed, so a pruned value can be discovered
  again. A daemon also runs this automatically after a successful `httpx`
  probe, in a worker thread and scoped to the hosts the probe actually tried:
  a name it never targeted is left alone. Coverage accumulates for the whole
  run and is pruned in one scan when the run finishes, so a stage that submits
  one `httpx` job per host still scans the log once; a standalone `httpx` job
  prunes when it completes. A failed, killed or timed-out probe adds no
  coverage, so it never deletes anything. Library controllers leave it off.
* `db-clear` deletes every candidate and OSINT record in the workspace log,
  along with the stored last auto-prune record (so the Database page does not
  show a stale removed count after a reset). It does not delete other sessions'
  archive files.

Both run in a daemon worker thread, not on the event loop.

Evidence selection (`candidate-evidence`) is pin-capped independently of the
record store: `min(64, max_records/4)` by default, releasing the least recently
selected pin. `/api/status` reports `http_evidence.pinned` and `pin_cap`. The
record remains readable until normal eviction, so a long engagement keeps
capturing after the pin budget is used.

## Workflow builder and URL triage

The **Build a workflow** panel creates a pipeline object and saves it with the
same `preset-save` action as the CLI/TUI. A stage has an ID, a tool, optional
upstream stage IDs, an input kind/transform, an output kind, an optional
per-stage `max_targets`, options JSON and a `params_only` switch. Blank upstream
means the pipeline's target seed. Tool readiness is rechecked by the daemon at
preview and run time, not by the browser.

Templates preload two graphs. The recon template is `subfinder → httpx → katana
→ whatweb → url-triage`. The validation template is `subfinder → gau + katana
→ whatweb → url-triage(endpoint) → arjun → url-triage(param) → dalfox +
sqlmap`. The first
triage feeds parameter discovery on a bounded set of paths; the second merges
discovered and passively observed parameters and keeps one URL per parameter
signature. The recon stage runs `whatweb` on at most 50 URLs in the recipe
and in the UI templates, so page-level stack checks stay bounded but cover a
larger bug-bounty scope. The target field
accepts a URL, but the stored seed is its hostname
because `subfinder`/`gau` require a bare domain (HTTP stages add the scheme
back). Caps are deliberately separate: 500 discovered URLs, 30 paths for
arjun, 50 triaged parameter URLs, then at most 10 XSS and 5 SQLi targets.

`url-triage` is a local, no-traffic pipeline node (not an installed binary and
not in `/api/tools` readiness):

| Option | Meaning |
| --- | --- |
| `unique: url` | normalised URL identity (fragment, default port and query order removed) |
| `unique: endpoint` | one representative per scheme/host/path, ignoring the query |
| `unique: param` | one representative per endpoint + sorted parameter-name set; URLs without parameters are dropped |
| `unique: host` | one representative per origin |
| `params_only` | drop URLs without query parameters |
| `drop_tracking` | remove `utm_*`, `gclid`, `fbclid` and similar tracking keys |
| `bucket` | keep one deterministic attack-routing label (`sqli`, `xss`, `ssrf`, `redirect`, `traversal`, `xxe`, `crlf`, `nosql`, `idor`, `ssti`, `cmdi`, `generic`) or `all` |
| `extension` | keep one exact suffix (`.zip`, `png`, `tar.gz`) or catalog family (`archive`, `image`, `document`, `script`, …) |
| `exclude_static` | drop image/archive/document/script/style/font/media/backup/config URLs |

Virtual stages appear in preview with `virtual: true` and no argv. Run progress
reports input/output counts plus collapsed/invalid/parameter counts; the stage
also reports extension counts/families and bucket counts, and the stage never
creates candidates by itself. The parameter vocabulary is persisted at
`src/warden/data/param-catalog.json` (PortSwigger Academy, SecLists and
PayloadsAllTheThings source attribution) and exposed read-only through
`/api/param-catalog`; buckets are routing hints, not vulnerability claims.
Downstream validation adapters remain
candidate generators: `dalfox` and `sqlmap` run their bounded, non-interactive
checks and still require `candidate-verify` for a finding. Warden does not add
SQLMap dump/os-shell flags or an automatic exploitation chain.

BBOT launch still uses the existing pinned adapter/profiles. Active BBOT requires
an explicit rate. Hosted Trickest still needs a reviewed binding, in-scope seeds,
cloud approval and sign-off. Burp handoff still needs a configured running MCP
endpoint and explicit approval. Adding browser controls does not certify these
external integrations; their real-service verification remains separate.

## Default limits and destructive actions

Discovery, job output and pipeline fan-out are bounded so an unattended scan
cannot exhaust memory or disk. Every bound keeps an explicit opt-out:

| Bound | Default | Opt-out |
| --- | --- | --- |
| candidate log (`--max-candidates`, workspace `max_candidates`) | 50,000 rows | `0` keeps every discovery |
| per-job output lines (`--max-output-lines`) | follows the candidate cap; 200,000 when candidates are unlimited | `0` limits the producer by its job timeout only |
| pipeline `max_jobs` | 1,000 submitted jobs | `0` in the pipeline specification |
| pipeline stage `max_targets` | unset: every upstream row reaches the stage | set a positive per-node cap in the builder |

`/api/status` reports the active `candidate_cap` and `output_line_cap`, so a
console can show which bound is in force instead of implying there is none.

### Surface freshness

`/api/surface` returns the snapshot's `generated_at`, `age`, `max_age`,
`expires_in`, `stale` and `building` fields. The daemon rebuilds a cached
surface every 60 seconds in a background thread, and `refresh=1` requests an
immediate rebuild. Until that walk finishes the request keeps serving the
previous rows marked `stale: true, building: true`, so the console shows the
snapshot time and a countdown rather than presenting old rows as live.

### Destructive database actions

`db-prune` deletes assets, services and endpoints whose host never answered an
HTTP status and keeps every finding candidate, verified or not. A finding is
only written by a validation stage that reached a responding target, so a live
engagement does not accumulate findings on dead hosts; the exemption guarantees
a purge can never destroy evidence an operator still has to triage.

`db-clear` is refused while any job is queued or running
(`delete all data is blocked while N job(s) are queued or running`). Use the
`stop-jobs` command (Database page: **Stop active jobs**) first; it cancels
every queued or running job in the workspace.

### Checkpointed pipelines and unsafe options

Durable checkpointing strips request material (proxy, headers, cookies, body,
exact argv) before a job is persisted. A node or job carrying those options is
reported as an unsafe-option blocker in the resume plan and `resume-run` refuses
it. The repair is to remove the override, use a saved auth profile, or delete
the checkpoint record (`checkpoint-run-delete`) and re-run. `/api/status`
reports `checkpointing` so the console explains this before a run starts.
