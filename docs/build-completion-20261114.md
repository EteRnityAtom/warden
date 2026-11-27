# Build completion — 2026-11-14

This guide applies to the Freebuff checkout. Run commands from Kali WSL in this
directory with `bash freebuff.sh`. The wrapper selects this checkout's Python,
managed-tool PATH, private data directory and socket. Restart an idle daemon after
updating source; the TUI refuses to launch with a different tool-option schema.
Do not stop an engagement daemon without first saving its in-memory state.

## Select, preview, launch

In the TUI, T sets the target, Space opens a tool's options and selects it,
E edits, F2 explains native flags, F3 validates a command without running it,
R launches only selected tools, and X clears the selection. The roster shows idle,
blocked and live job states. F1 shows help. Starting the TUI does not launch scans.

CLI equivalents:

```bash
bash freebuff.sh readiness nmap
bash freebuff.sh run nmap 127.0.0.1 --preview -- -Pn -sV -p 8080
```

Readiness distinguishes an installed executable, missing dependencies/credentials,
required options and a blocked adapter. It does not claim a tool has passed a live
positive smoke. Preview uses the daemon's normal target/option/wordlist validators.
The default readiness roster includes source scanners and BBOT/Trickest. Both
`readiness trickest` and `readiness trickest-cli` inspect the actual
`trickest-cli` executable and the same token gate; the response identifies
`run-trickest` and the need for a reviewed binding. BBOT identifies
`launch-bbot`, while source scanners identify `run-source`.
It creates no job or tool process. DNS resolution can occur. Proxy/CA/private
credential files are added only at actual launch. TUI launch revalidates the
receipt, so changed options, scope, resolution or executable identity require a
new plan. A preview is not a substitute for runtime scope enforcement.

Native syntax remains reviewed per tool, not arbitrary shell execution. Warden
owns target, output format, subprocesses and routing. HTTP tools use the shared
request meter; DNS/TLS/raw protocol tools report native limits separately.

HTTP wordlist tools now accept mixed endpoint/payload lists without a path-only
blacklist or content rewriting. File/line bounds remain enforced, and FFUF `-ic`
and `-D` preserve native comment/extension semantics. Scope, rate and sensitive
URL rules apply to actual generated requests. Sensitive URLs are held per request
unless explicitly approved for that job, and holds do not become candidates.
FFUF exposes URL/body/header templates, including uppercase FUZZ in the hostname
when wildcard scope permits it. See [the fuzzing verification guide](fuzzing-verification-20261114.md).

## Selected tools to parameter URLs

Select the desired discovery/crawl/parameter tools, set the target, and press U.
For example, selecting only Subfinder, Amass and Katana runs exactly those tools.
Discovery candidates feed Katana as scoped derived targets; the original seed is
included. No HTTPx or parameter scanner is silently added. The Candidates pane
switches to parameter URLs from that run. R retains its independent-job meaning.
The recipe enables Katana's native `-duf` control so distinct URLs remain visible
even when their response bodies match. Set `disable_unique_filter: false` in
that tool's options to explicitly restore native content filtering. Standalone
Katana jobs keep the tool's default unless you select this control.

```bash
bash freebuff.sh run-recipe url-params lab.example --tools subfinder amass katana
bash freebuff.sh run-results RUN_ID
bash freebuff.sh export params.ndjson ndjson --params-only --run RUN_ID
```

`--spec options.json` supplies a JSON map of selected tool names to their Warden
options, including `native_args` if desired. Options for an unselected tool are
rejected. `--max-hosts` and `--timeout` bound expansion and total duration.
Sensitive derived URLs are held for manual review; dropped/truncated inputs and
partial runs remain visible. Intermediate results remain in memory and can be
viewed without the parameter filter. A run-scoped filter includes repeated
observations even when the surviving candidate was first seen in an older job.

`run-pipeline FILE` accepts version-1 JSON with explicit nodes and typed inputs.
An example is in `examples/selected-url-pipeline.json`. Inputs can reference
prior node IDs, choose a candidate kind and transform to host or URL. Cycles,
unknown nodes/tools, collectors and blocked adapters are rejected before launch.
Each derived target goes through the normal scope gate again. Cancelling a run
cancels its managed jobs. A downstream empty result is shown explicitly.

## Reviewed local workflow imports (Mode A)

Mode A never evaluates a downloaded workflow's commands. First inspect an
exported JSON/YAML document:

```bash
bash freebuff.sh workflow-inspect workflow.json
```

For nested formats, use `--nodes-path workflow.nodes`. Record its returned
`source_sha256` in a binding with `version: 1`, `reviewed: true` and explicit
`mappings`. Each mapping contains `source_node` plus the same local node fields
as a pipeline (`id`, `tool`, `input`, `options`, optional `output`). Workflow
formats are not assumed to share one universal schema. YAML aliases are rejected.

```bash
bash freebuff.sh workflow-import workflow.json lab.example --binding binding.json
bash freebuff.sh workflow-run workflow.json lab.example --binding binding.json
```

Import previews the mapped pipeline and unmapped node IDs without launching.
Run is an explicit launch. A changed source hash requires review again. Paths in
binding options resolve relative to the binding. This is distinct from hosted
Trickest Mode B, whose reviewed nonrecursive binding/cloud-signoff requirements
remain in force. No hosted run has been proven by local import tests.

## Harness integration

The four known scripts remain under the configured kit root, normally
`/mnt/c/PentestTools`. Read-only `harness-job classes|status|js-status|vuln-report`
creates a visible, cancellable job. Shell status commands are invoked as
`bash SCRIPT ...`; execute-bit behavior on `/mnt/c` is irrelevant.

`harness-plan NAME TARGET --tools TOOL ...` translates explicitly selected tools
declared in that script into governed adapter stages. `harness-run` launches that
plan. It does not execute arbitrary shell code from an active legacy pipeline or
claim to reproduce every legacy stage/flag. Use the reviewed workflow binding
when the desired legacy data flow needs a more precise translation. The source
hash and selected stages are reported; scope, metering, limits and cancellation
remain under Warden's normal job runner.

## Cloud report ingestion

Prowler and ScoutSuite keep their existing report parsers. Pacu is consumed as a
reviewed export, not by guessing the shape of a private session database:

```json
{"schema":"warden.cloud-findings/v1","tool":"pacu","findings":[
  {"check":"s3-public-policy","resource":"arn:aws:s3:::lab-bucket",
   "severity":"high","status":"CANDIDATE","evidence":{"note":"reviewed export"}}
]}
```

Use `ingest FILE --format pacu --resource-scope FILE`. Credential-named evidence
fields are redacted. Original-record hashes are retained. Explicit cloud resource
scope is required by the existing ingestion gate. PASS/CLEAN records do not
become candidates. Failed checks remain unverified `finding_candidate` records
and feed cloud coverage; report ingestion contacts no cloud account.

## Browser view and drift comparison

`warden web` is a read-only loopback dashboard over the same daemon socket. It
shows status, jobs, candidates, runs, watches and events and refreshes every few
seconds. The URL contains a per-process token; the page sets an HttpOnly,
SameSite=Strict cookie, rejects non-loopback `Host` headers and answers every
other method with 405. It has no launch, stop or save route; those remain in the
CLI and TUI where approval, scope and native-argument validation live.

```bash
bash freebuff.sh web --port 8765
bash freebuff.sh web --open
```

`diff` adds the change-detection view common to Nettacker, ARL-Next and Sn1per:

```bash
bash freebuff.sh diff baseline.sqlite
bash freebuff.sh diff old.sqlite --against new.sqlite --kind service
```

A saved snapshot is required as the baseline because the workspace is otherwise
in memory only. The comparison reports added/removed candidate identities with
totals, a display cap (`--limit`) and an `incomplete` flag when bounded buffers
or drops make the comparison partial. It reads the snapshot read-only, rejects
symlinks and non-Warden files, and makes no network request. Watches keep their
own per-run drift in `last_diff`; neither view proves a removed asset is offline.

## Persistence, secrets and authentication

Save/export now capture a consistent in-memory snapshot and do disk work off the
daemon event loop. Later candidate mutations do not alter an in-progress snapshot.
An explicit write finishes atomic cleanup when a request is cancelled. Snapshot
capture itself is proportional to the configured bounded state buffers.

State still remains in memory unless the operator saves/exports. An optional
`daemon --journal PRIVATE_PATH` records bounded events through a worker queue.
Status reports queued/written/dropped/error counts. This event log is not a WAL,
automatic recovery mechanism or substitute for `save`. No periodic checkpoint is
enabled by default.

Keys use the OS keyring when its optional approved backend is available and the
write succeeds; otherwise they remain session-only. `key-set` and status report
the actual storage backend. Provider
configuration files for Subfinder, URLFinder and Waymore are staged privately
and removed after execution. Optional keyring dependencies can be installed with
the `keyring` extra; an available package does not imply an unlocked OS keyring.

Named HTTP authentication profiles now work across metered HTTP adapters. Supply
an explicit HTTP(S) URL. The meter injects the profile only at that exact origin
(scheme/host/port), strips credentials across origin changes, and does not carry
proxy-owned cookies between tool requests. Tools retain their own cookie state.
`profile-diff` supports metered tools. Profiles are unavailable for unmetered
native-protocol/provider adapters. Secrets remain redacted from output.

## Installation and proof

x8 is a Rust tool: setup builds pinned upstream v4.3.0 source using the bundled,
integrity-checked Cargo lockfile. It no longer installs an unrelated PyPI package
with the same name. The compatibility lock pins `time` to 0.3.36 because the
upstream 0.3.20 lock fails with the installed modern Rust compiler. Installation
stages/probes the replacement before publishing it. Building requires Rust and
network access; the normal setup flow supplies prerequisites on supported Kali.

Verification records now include declared per-capability source dependencies,
framework runtime records, backend executable/launcher/Python source dependencies,
and bounded scenario history. UI-only edits do not invalidate a parser proof.
Changes to code actually used by a tool do. Launch/parse, observed progress and
measured HTTP traffic are reported as separate capabilities. A successful
zero-candidate execution is not positive parser proof.

Run the local sweep with the Freebuff wrapper after source changes are complete:

```bash
bash freebuff.sh --python -m pytest -q
bash freebuff.sh --python scripts/verify_adapters.py
bash freebuff.sh --python scripts/smoke_selected_pipeline.py
bash freebuff.sh --python scripts/smoke_bbot_local.py
```

The checked-in historical reports are not current certification. A fresh Kali
installation, hosted Trickest, real Burp MCP and cloud-rotation integration need
their own real-environment proof. The last three live integrations remain
explicitly deferred. BBOT 3.x remains a separate migration; 2.7.1 is the supported
pin. Install-only catalog entries and intentionally gated adapters are identified
as such, rather than presented as launchable/verified tools.

The latest completed regression run passed 1,257 tests and 24 subtests. Native
input/form/argv checks passed 5,354 cases across 328 mapped controls. Forty of
55 adapters have current positive fingerprints on this installation; fifteen
remain unverified. Native percentage progress was observed in two smokes, not
all tools. BBOT 2.7.1 active HTTP launch and attach passed against owned loopback
fixtures using its genuine line-delimited `output.json` bytes. Public-target,
account-specific and OOB behavior still needs its own proof.

The broader catalog contains install-only entries. It does not promise that
every listed tool has a target-job adapter. Cloud CLIs do not yet have a typed
account/resource launch contract; cloud posture is ingested from reviewed
reports. Governed harness stages preserve Warden's controls and do not reproduce
arbitrary legacy shell commands. Optional WAL recovery, graph navigation and
BBOT 3.x remain future implementation work.
