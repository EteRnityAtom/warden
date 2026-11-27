# Local gap closure — 2026-11-16

This round adds only local, single-operator capabilities that fit Warden's
scope, plan and manual-verification boundaries.

## Added

### SARIF export

`export PATH sarif` writes SARIF 2.1.0 with one Warden run. Every result is a
`note`, carries a stable candidate fingerprint, and states that manual
verification is required. Verified operators are recorded as a property, not
promoted into a finding. Filters (`--kind`, `--params-only`, `--job`, `--run`)
apply before writing.

### HackerOne structured-scope import

`scope-import PROGRAM.json --output scope.txt` reads a local HackerOne JSON
export, keeps assets eligible for submission, converts supported URL, wildcard,
domain, IP and CIDR assets to Warden scope rules, and writes a new private file.
It never contacts HackerOne or starts a scan. Unsupported application/source
assets and ineligible rows are skipped. The generated file still requires
operator review and an explicit `daemon --scope ... --authorized`.

### Recurring validated pipelines

`pipeline-schedule FILE --interval N [--name NAME]` validates a normal pipeline
once when the schedule is created, then runs it through the same
`run_pipeline()` path on each tick. Ticks do not overlap. A failed tick records
`last_error` and keeps the schedule alive. `pipeline-schedules` shows state and
`pipeline-unschedule ID` stops and cancels the active run.

Schedules are daemon-lifetime state, like watchers. They are not written to
SQLite snapshots and therefore must be recreated after a daemon restart.

## Deliberately not added

- Multi-user accounts, RBAC, SSO and shared workspaces.
- Worker fleets, cloud provisioning or a hosted asset graph.
- Automatic exploitation or candidate promotion.
- A second persistent inventory database. Existing `save`/`diff` already gives
  local snapshot history and change detection without adding a competing store.
- MCP server control and visual workflow graphs. These are larger product
  surfaces, not small completion items, and should not be half-built behind the
  current local operator boundary. Native HTTPX `-ss` capture, private
  screenshot retention, and the authenticated **Results -> Visual triage**
  gallery are implemented; they require a local Chrome/Chromium runtime.
