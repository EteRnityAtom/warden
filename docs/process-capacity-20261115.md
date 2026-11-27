# Process IDs, stopping jobs and workspace capacity — 2026-11-15

This update applies to the Freebuff checkout. A profile selected with P is an
engagement workspace with its own daemon/session. Auth header profiles inside a
workspace remain a separate setting.

## Processes and stop controls

Processes now shows **Tool | Job ID | PID | Workspace | State | Progress | Cand**.
Every job has a visible Warden job ID. The OS PID appears once its subprocess
starts. Queued jobs without a subprocess show a dash. After exit, the table
retains the last PID for inspection; it is not a live process identifier.
Job output/detail distinguishes the active PID, last PID and sampled child PIDs.

Highlight a row with the arrow keys and press **K**, or click **Stop selected**.
After opening a job's detail, **Stop this job** and K act on that job. Stopping
FFUF leaves independent Katana/other jobs running and retains collected results.
Typing k in the command input remains ordinary text. The command equivalent is
`kill JOB_ID`, not an OS PID. A scheduled watch can run again later; stop the
watch separately from its Watches tab when that is intended.

The Workspaces tab shows each daemon's PID, running/queued counts and job/candidate
counts. Processes and candidates remain scoped to the selected workspace. A stop
request captures that socket, job ID and daemon instance; a stale instance is
rejected. Profile switching waits for an outstanding control operation.

The process view prioritizes running jobs, then queued jobs, then history. It
retains up to 500 rows and preserves selection/scroll as rows change. Since the
per-workspace parallel limit is 256, active running jobs fit within this view
even when completed history is much larger. CLI inspection also supports:

```bash
bash freebuff.sh jobs --state active --limit 500
bash freebuff.sh jobs --active-first --limit 500
bash freebuff.sh jobs --state queued --limit 100 --offset 100
bash freebuff.sh kill JOB_ID
```

## Capacity and explicit limits

| Setting | Supported bound | Default |
| --- | --- | --- |
| Managed workspace records | 64 | Created explicitly by the operator |
| Named sockets in a TUI profiles file | 64 | Current socket plus managed workspaces |
| Parallel jobs per workspace | 256 | 3 |
| Parallel jobs per target host | 256 | 3 |
| Retained jobs per workspace session | 10,000 | 10,000 |
| HTTP rate cap per workspace/host | 100,000 configurable maximum | 5 requests/sec |

These are configurable bounds, not a guarantee that every combination fits a
machine. Capacity refers to concurrent job instances; the existing adapter catalog
remains 53 target adapters and two source scanners.

The New workspace dialog exposes parallel, host-parallel, rate and host-rate
limits. Creation persists these limits in that workspace's private registry
record and applies them on subsequent starts. Older records retain their small
defaults. For an already running workspace, the command input accepts
`parallel 128 128`; this changes the current session's parallel limits. Rate caps
are configured at daemon/workspace startup, independently from that command.
For example, a manually launched daemon can specify `--parallel 128
--host-parallel 128 --rate-cap 5 --host-rate-cap 5`.

Metered HTTP jobs no longer consume an idle declared-rate reservation while
waiting. Actual global/host/job token buckets still meter each outgoing request.
Native protocol/provider tools retain their declared native limits/reservations
and separate traffic reporting. A low native reservation budget can queue native
jobs even with available process slots. Caps apply within each workspace; total
machine traffic is the sum of its active workspaces.

Install/check the shared toolkit before starting many workspaces. Managed
workspaces share executable paths while keeping scope, session state, keys,
auth contexts, sockets, logs and data directories separate. Starting a workspace
does not select or launch any scan.

## Verification

* **1,272 tests and 24 subtests passed.** The focused TUI/process checks also
  passed after the final display adjustments. Ruff and whitespace checks passed.
* **30 genuine daemon processes ran 105 fixture jobs each: 3,150 simultaneous
  local subprocesses.** All 30 TUI profiles displayed their own job IDs/PIDs;
  workspace daemon PIDs and running/queued counts matched their actual processes.
* Candidate stores remained separate. A cross-instance stop was rejected. A
  single-job stop affected only that job; stopping one workspace left the others
  running. Cleanup left **zero live fixture processes**. The final run took
  40.27 seconds; its largest measured status round trip was 0.001 seconds on this
  machine. Those timings are observations, not service guarantees.
* Five real binaries ran together against an owned loopback HTTP fixture:
  **FFUF, Katana, Feroxbuster, Gobuster and HTTPx**. Their five job IDs/PIDs appeared
  in Processes. K stopped FFUF through actual TUI/IPC; the other four tools
  remained running. The test then cleaned up all of its own processes.
* The existing native/runtime comparison again produced 39 positive paired
  results, with provider/gated/inconclusive cases recorded separately. The eight
  FFUF native request comparisons, KXSS, Subzy and source scanner checks passed.

The scale fixture uses sleeping local processes. Real scanners have different
CPU, RAM, file descriptor and traffic costs. Benchmark representative real tools
on the intended hardware before selecting production concurrency. Monitoring is
batched off the event loop and walks each Linux process tree directly, avoiding
a full system process scan per tool.

Evidence: `reports/workspace-stress-final.json`, `reports/stop-tools-tui.json`,
`reports/process-capacity-tests.xml`, `reports/native-vs-warden.json` and
`reports/ffuf-native-comparison.json`. The repeatable scale command is:

```bash
bash freebuff.sh --python scripts/stress_workspaces.py --profiles 30 --jobs 105
```

## Load the updated UI/server

Both the daemon and TUI must load the updated source to display active PIDs.
The idle Freebuff daemon was refreshed with scope preserved. From this checkout
inside Kali WSL, run `bash freebuff.sh tui` to connect to that updated instance.
An older daemon with unsaved session state was deliberately retained. Save/finish
that session before restarting its daemon; reopening only its TUI cannot add PID
tracking to an already running older server. New managed workspaces start the
updated server automatically.
