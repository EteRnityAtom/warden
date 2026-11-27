# Framework review and Warden changes

This is the earlier source-pattern review. Warden subsequently gained the local
web operator client; see `web-operator-api.md` and `review-followup-20261115.md`
for the current interfaces and verification. The earlier web-UI assessment below
records that review's scope rather than the current feature list.

The review covered the execution, workflow, event or workspace modules linked
below, pinned to the listed source commits. It was a targeted architecture/code
review, not an audit of every dependency or a claim that all features of these
products have been ported. Source URLs, file sizes and SHA-256 hashes are in
`reports/framework-source-review.json`. No downloaded framework code was executed,
installed into Warden or copied into its runtime.

| Framework / reviewed code | Useful pattern | Warden result |
| --- | --- | --- |
| [Osmedeus dependency validation](https://github.com/j3ssie/osmedeus/blob/1c8a16cdb6a07eeac41f5f42607c4675b71a0315/internal/parser/validator.go), [parallel executor](https://github.com/j3ssie/osmedeus/blob/1c8a16cdb6a07eeac41f5f42607c4675b71a0315/internal/executor/parallel_executor.go), run control plane | Check configuration before work, bounded workers, run-specific cancellation, explicit task lifecycle | Added pipeline preview, stage timing/counts and terminal states. Kept Warden's existing concurrency limits and owned process-group cancellation. |
| [BBOT event manager](https://github.com/blacklanternsecurity/bbot/blob/beca7d2fadeae998acb23b6c5c375f42acceb316/bbot/scanner/manager.py), event model | Typed events, provenance, bounded queues and duplicate handling | Existing candidate kinds, observations, raw event evidence and BBOT ingest already cover the core pattern. Verified that `data_json` fallback already exists. BBOT launch remains pinned; no automatic 3.x migration. |
| [reconFTW parallel utilities](https://github.com/six2dez/reconftw/blob/39252113a854bdac0b785f144b9fae1fa8ca35fc/lib/parallel.sh), validation and CLI dispatch | Visible task status, progress/heartbeat, configurable parallelism and preflight | Added observed stage/job summaries and preview commands. Existing deadlines/process-tree cleanup stay intact. A completed cache marker is not treated as current scan evidence. |
| [Sn1per public CLI](https://github.com/1N3/Sn1per/blob/24368bd0bf32969764d73556e920f713876663c9/sniper) and configuration | Workspace selection, separate result layout and explicit workspace operations | Added a profile dropdown and Delete button. Warden removes registration and archives files; it does not use recursive file deletion for this operation. Paid GUI code was not reviewed. |
| [Reconmap command executor](https://github.com/reconmap/reconmap/blob/69835e559ec44e256efe0ad3f833c95f02247ba5/src/shared-lib/pkg/io/executor.go), CLI argument handling, project/command models | Separate user interface, command definitions and execution; capture stdout/stderr independently | Retained Warden's daemon boundary and direct argv execution. Profiles remain separate daemon sessions. A new browser server is unnecessary for the requested selector/delete controls. |
| [SpiderFoot scan lifecycle](https://github.com/smicallef/spiderfoot/blob/0f815a203afebf05c98b605dba5cf0475a0ee5fd/sfscan.py), event model | Named scan state, event parent/source metadata and lifecycle tracking | Added readable pipeline stage state/timing. Existing unverified candidates/observations remain the result boundary; tool output is not promoted automatically. |
| [OWASP Nettacker module execution](https://github.com/OWASP/Nettacker/blob/02275b6be0abe2d6dfa3c322d46c3677f828ff9f/nettacker/core/module.py), app/API engine | Declared inputs, dependency-aware steps and scan IDs | Added dependency layers to preview and explicit downstream failure behavior. Only tools declared by the operator are launched. |
| [reNgine custom task lifecycle](https://github.com/yogeshojha/rengine/blob/de4199222cca5618f1255930ce78987e47d43a99/web/reNgine/celery_custom_task.py), scan engine models/default engines | Configurable task sets, YAML configuration and recorded success/failure lifecycle | Added JSON/YAML pipelines, stage input/output counts, elapsed time, failure/skip reasons and run-level progress. Warden continues using its local async runner rather than adding Redis/Celery. |

The supplied `osmedeus/osmedeus` API URL returned 404 during the review. The
review used the current public `j3ssie/osmedeus` repository instead.

## Profile selector and deletion

The top Profile dropdown chooses a named daemon directly. P still cycles through
profiles. Switching clears client drafts/views and discards late replies from the
previous daemon. It never launches a tool.

Delete profile opens a confirmation for the selected profile:

- A **managed workspace** is stopped using its stored process identity. If it has
  unsaved state, choose a SQLite save path or explicitly discard that in-memory
  session. Its registry entry is removed and its directory is moved under
  `<workspaces-root>/.deleted/…`. The archive path is shown in the event log.
- An **external connection** is removed only from the selector. Its process,
  jobs, memory and files continue unchanged. Warden does not own its lifecycle.

Cancel changes nothing. A failed save retains the profile and its session. A
stale confirmation after restart/recreation is rejected. Archive rename failure
restores the registry entry. Files outside the selected workspace are untouched.
Deleting the last profile leaves an empty UI; N can create a new workspace.
Reopening after removing the default connection chooses an available profile.
Managed workspaces discovered from another client appear in the dropdown.
Original external profile configuration files are not rewritten. Hidden shortcut
preferences are private, locked and atomically written.

Restore removed shortcuts explicitly:

```bash
bash freebuff.sh tui --restore-profiles
# With an existing external profile map:
bash freebuff.sh tui --profiles /path/profiles.json --restore-profiles
```

## New workflow commands

```bash
bash freebuff.sh pipeline-preview examples/pipelines/local-web.yaml
bash freebuff.sh run-pipeline examples/pipelines/local-web.yaml
bash freebuff.sh run-progress RUN_ID
```

Preview reads configuration, checks dependencies/options/files and shows example
argv in topological layers. It runs no scan and creates no jobs/runs. Dependent
inputs are examples based on the seed; discovered targets are validated again at
runtime. Preview has a bounded preparation budget. JSON and data-only YAML are
supported, without evaluating templates or shell programs.

`run-progress` reports stage states, dependencies, input/output counts, job IDs,
job outcome counts, candidate counts and elapsed time. Its completion percentage
counts terminal stages, including failed/skipped ones. It is not a fabricated
request/packet scan percentage. Cancellation updates queued/running stages and
terminates only the run's owned jobs.

Set `on_upstream_failure: skip` on a node to avoid launching it after a failed or
partial dependency. `continue` retains the previous behavior of consuming any
available upstream results. Both choices are explicit workflow behavior; no
additional tools or attack stages are inserted automatically.

## Web UI assessment and remaining work

A web UI is not required for profile selection, deletion or these CLI workflow
improvements. A future collaborative dashboard would need an authenticated HTTP
bridge, workspace permissions, explicit mutation controls and bounded event
streaming. This review added no HTTP control server; the separate follow-up adds
`warden web`, a token-guarded, loopback-only, read-only dashboard (status, jobs,
candidates, runs, watches and events) with no launch/stop/save route. That is an
observation surface, not a collaborative control plane: RBAC, per-user scopes,
mutation endpoints and server-sent events remain unimplemented.

The same follow-up adds `warden diff SNAPSHOT [--against SNAPSHOT]`, the drift
view used by Nettacker/ARL-Next/Sn1per: added and removed candidate identities
against a saved baseline, with bounded display and an `incomplete` flag. It reads
only a local snapshot and never contacts a target.

Optional future work: fingerprinted opt-in workflow checkpoints, deeper asset
lineage views, additional report parsers, a separate BBOT 3.x launch adapter and
bounded event streaming for a future authenticated dashboard. These are not
represented as implemented. Real hosted Trickest, Burp MCP and deployed rotation
verification remain deferred from the earlier task.

## Additional frameworks reviewed (public docs, 2026-11-15)

These were reviewed from their public documentation and source layout, not
installed or executed. The column states what Warden has now, not what the
framework does in full.

| Framework | Mechanism worth knowing | Warden status |
| --- | --- | --- |
| OASM | Job registry with Queued/Running/Completed/Failed/Cancelled, manual or scheduled triggers, workers claim queued jobs, results merge into an asset inventory, notifications on new assets | Jobs and watches already record queued/running/terminal states and emit events; `diff` adds inventory change detection. Asset groups with cron schedules, worker fleets and an asset inventory separate from candidates are not implemented. |
| ARL-Next | Light/heavy queue separation for large scans, asset groups with one-shot and periodic monitoring, bulk result writes, MCP server with scope keys | Warden keeps bounded global/host concurrency, process-group cancellation and per-tool watches. Separate priority queues, per-group schedules, bulk write tuning and MCP are not implemented. |
| AutoRecon | Per-target `scans/`, `loot/`, `report/` layout, port/service/report plugin types, include/exclude tags, suggested manual commands, command log | Warden records tool, argv, output and evidence per candidate with JSON/CSV/NDJSON/Markdown export. A per-target loot directory, plugin tag filters and generated manual-command lists are not implemented. |
| FinalRecon | Modular check flags (`--headers`, `--dns`, `--ssl`, `--crawl`), security-header categorization, soft-404 filtering by content length and redirect clustering | Warden exposes per-tool option forms and `nomore403`/ffuf filters through adapters; it does not reimplement these checks itself. |
| ars0n-framework-v2 | Workflow phases, central database, AI/MCP access, scan diffing, ROI ranking of subdomains | `diff` provides scan change detection. ROI scoring, phased beginner workflows and an MCP surface are not implemented. |
| Faraday | 120+ report parsers, automatic duplicate merging, vulnerability templates, REST import API, agents with schedules | Warden ingests Prowler/ScoutSuite/reviewed Pacu exports and runs its own adapters; a generic multi-tool report importer, dedupe merge policy and templates are not implemented. |
| ArcherySec | Multi-scanner dashboard, project view, vulnerability trends over time | The browser console is a current-state view; historical trend charts and multi-scanner project aggregation are not implemented. |
| OWASP Amass | OAM asset database, `oam_track` for newly discovered assets, graph visualization | Snapshot `diff` covers the "new since last scan" question. A graph model and visualization are not implemented. |
| ReconNess | Continuous recon targets and agents with notifications | Per-tool watches plus `monitor_diff` events and the notifier cover the basic loop; agent fleets and multi-tenant scheduling are not implemented. |
| LunaFox, Red Kite, EasyEASM, AttackSurfaceMapper, Recon-ng, Axiom | Distributed agents/fleets, Kubernetes deployment, module ecosystems, cloud scan infrastructure | Out of scope for this round: Warden remains a single-host daemon with an explicit tool chain, not a distributed platform. |

The common lesson across these projects is not a missing scanner but the
separation of inventory, job lifecycle and change history. Warden now has the
change view (`diff`, watch `last_diff`) and a read-only browser surface without
adding a second execution path, which keeps scope, approval and argument
validation in one place.

## Verification

The mounted checkout regression passed 1,311 tests and 24 subtests. The final
expanded suite passed 1,315 tests and 24 subtests on a hash-identical Linux copy,
with source hashes unchanged during execution and no failures/skips. The final
JUnit report and source attestation are `reports/profile-final-tests.xml` and
`reports/profile-final-source-proof.json`. Ruff and diff whitespace checks passed.

`reports/pipeline-cli-smoke.json` records the real HTTPx/Katana CLI/IPC fixture.
`reports/profile-delete-stress.json` records 30 independent daemons and 3,150
simultaneous local fixture processes, isolated deletion, retained archive files
and zero live leftovers. No real user profile was deleted for these tests.
The loopback adapter refresh passed 21 configured scenarios; 32 target adapters
need other fixtures/targets. This is not a claim of full engagement certification
or proof that 3,150 real scanners fit the host's CPU/RAM.
