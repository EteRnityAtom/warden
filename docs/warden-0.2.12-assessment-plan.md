# Warden 0.2.12 assessment repair plan and progress report

Date: 2026-12-28
Version: 0.2.12
Primary reference: `32fd516ff82c`, target `https://vflyorions.in/`, recipe `haddix-deep-recon`.

This document is the persistent engineering plan and progress record for the
assessment repair cycle. Source edits started only after this plan existed.

## Evidence reviewed

- Full source audit of the controller, adapters, stage pipeline, health
  taxonomy/remediation, request meter, CLI, daemon, web console, offline viewer,
  targets/workspaces, catalog, installer and source jobs.
- Existing regression tests and the previous repair report
  (`docs/warden-0.2.12-repair-report.md`).
- Runtime WSL state, installed package, live daemon process/command, target
  metadata, historical daemon/web logs, results and candidate SQLite databases.
- Controlled local tools: x8 4.3.0, arjun 2.2.7, SecretFinder, sslscan, sslyze,
  testssl, naabu, katana and a local HTTP fixture.
- Windows/WSL network diagnostics, the Startup logon entry, WSL systemd service
  and headless Windows Firefox probes.

## Final runtime facts confirmed

- The fixed 0.2.12 package is installed in `/home/user/warden/venv` and copied
  to `/home/user/warden/source`. `warden.console_security` and
  `warden.daemon_config` import from the installed package.
- The target `vflyorions.in` was migrated from the old daemon (PID 40235) to
  the fixed daemon. Its record and `/run/daemon.json` both have `meter_http`
  true, mode `0600`, `meter_mode=shared-meter`, request meter enabled with rate
  cap 1000/s and host cap 1000/s, 230 candidates, and results DB ready.
- The old exposed `targets/vflyorions.in/web.log` contained a token URL with
  mode `0644`; it was overwritten with a redacted note and mode `0600`. A scan
  of target, workspace, log, run and config files found no other token URLs.
- The historical token-bearing console URL was removed from the filesystem.
- WSL uses mirrored networking (`networkingMode=mirrored`) and systemd
  (`/etc/wsl.conf` `[boot] systemd=true`).
- The persistent user unit `warden-console.service` is enabled and active on
  `127.0.0.1:8765` only. `Linger=yes` is set for `user`. The private auth file
  `/home/user/warden/run/web.url` has mode `0600`; it is removed on clean stop
  and rotated on restart or workspace switch. The journal contains no `token=`
  values.
- The per-user Windows Startup entry
  `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\Warden Console.cmd`
  was installed and tested. It boots WSL and starts the console service after
  Windows logon; no administrator rights or Freebuff Desktop are needed.
- WSL restart was tested with `wsl.exe --terminate kali-linux`. Port 8765
  closed, no distro was running, then the Startup entry booted WSL and restored
  the console (`401` without token, active service) and the target daemon
  (new PID, `--meter-http`, `shared-meter`, 230 candidates, results DB ready).
- Windows headless Firefox 161 with clean temporary profiles reached loopback
  directly: the base URL returned the expected `401` page, and the authenticated
  URL loaded the Warden console UI. A Firefox Marionette check verified the
  browser JavaScript authenticated and rendered live target data (workspace
  `vflyorions.in`, `LIVE`, `Scope enforced`, 230 candidates, no `reconnecting`).
  Screenshots were inspected.
- Non-admin PowerShell listed two inbound allow rules named `firefox.exe` and
  no visible QoS policy. `Get-NetQosPolicy` did not show a Firefox DSCP 46
  policy to a non-admin account. It cannot be confirmed or removed without an
  elevated administrator check.

## Prioritized defects, root causes, fixes and validation

Status values: `pending`, `in_progress`, `implemented`, `verified`, `blocked`.

| ID | Priority | Defect and root cause | Source locations | Fix | Validation criteria | Status |
| --- | --- | --- | --- | --- | --- | --- |
| A1 | P0 | Naabu DNS/target message `no valid ipv4 or ipv6 targets were found` fell through to `crash`; no Naabu request-failure pattern existed. | `src/warden/health/taxonomy.py` | Added Naabu crash/bad-input/network signature ordering, including target-resolution and DNS wording, and shared request-failure patterns. | Regression tests: DNS wording -> `network`; invalid input -> `bad_input`; panic -> `crash`; request-failure line detected; network retryable, bad_input/crash not retried. | verified |
| A2 | P0 | Katana JSON error records were counted as malformed; partial crawl behavior needed verification. | `src/warden/adapters/mvp.py`, `src/warden/core.py`, `src/warden/health/taxonomy.py` | Confirmed JSON error/diagnostic detection, preserved valid partial crawl records, kept malformed JSON parse gaps and network visibility. | `test_katana_error_records_are_ignored_and_partial_crawl_succeeds`, `test_katana_default_bounds_and_network_retry_throttles` pass. | verified |
| A3 | P0 | X8 ignored-line filter recognized only `page N -> N`; real output uses `code N -> N`, reflection and status diagnostics. | `src/warden/adapters/enum.py` | Added documented X8 diagnostic formats (`page`, `code`, `text` with optional `Response:`/`page :`/name prefix, `reflects`, `changes reflections`, banner/config lines, NUL-padded GET template lines) without swallowing malformed rows. | Unit tests for X8 diagnostics and real x8 fixture pass; malformed diagnostic-like line remains a parse gap. | verified |
| A4 | P1 | Hakrawler/SecretFinder expected non-candidate output handling was incomplete (`javascript:void(0)`, URL/filename narration, JavaScript source lines such as `return`). | `src/warden/adapters/recon.py`, `src/warden/adapters/enum.py` | Kept Hakrawler scheme/banner filtering and added SecretFinder narration/URL/asset-label/JavaScript-keyword filtering while keeping malformed rows as parse gaps. | Tests cover `javascript:void(0)`, valid URLs, SecretFinder URL/asset labels, JavaScript keywords, valid `name -> value`, malformed rows. | verified |
| A5 | P1 | Arjun bare `418`/`429` matching could hit URLs/ports; confirmed rate-limit vs timeout-hint classification needed response context. | `src/warden/health/taxonomy.py`, `src/warden/adapters/enum.py`, `src/warden/adapters/arjun_compat.py`, `src/warden/core.py`, `src/warden/health/remediate.py` | Replaced bare-number matching with response-context status evidence and exact Arjun messages; kept timeout hint `network`, confirmed limit `rate_limit`, stable-mode retry and circuit recovery. | Tests: URL containing 418/429 not rate_limit; timeout hint network; confirmed limit rate_limit; contextual status rate_limit; circuit quarantines and recovers. `test_circuit_breaker_blocks_then_half_opens_and_clears_on_success` passes. | verified |
| A6 | P1 | TLS validation existed only for sslscan; testssl and sslyze could receive plain HTTP port 80; pipeline filter/collapse covered sslscan only. | `src/warden/adapters/spec.py`, `src/warden/adapters/attack.py`, `src/warden/pipelines.py`, `src/warden/health/taxonomy.py` | Added shared `tls_endpoint()` rejecting non-HTTPS, port 80, credentials and malformed URLs; used it in all three adapters and TLS/origin pipeline filtering; added TLS DNS/negotiation/missing-engine signatures. | Tests cover all three rejecting `http://` and `:80`, accepting HTTPS default/custom ports, pipeline filtering only plain HTTP, and network error diagnostics. | verified |
| A7 | P1 | Existing Katana/WAFW00F/Waymore fixes needed regression and partial-failure coverage. | `src/warden/adapters/mvp.py`, `src/warden/adapters/attack.py`, `src/warden/waymore_bridge.py`, `src/warden/core.py` | Kept bounded defaults/retry/partial behavior; added/confirmed partial WAFW00F, Katana timeout/partial, provider isolation and retry-backoff tests. | `test_wafw00f_preserves_csv_hit_with_timeout_and_fails_when_empty`, `test_waymore_provider_429_retry_and_isolation_and_visible_status`, Katana tests pass. | verified |
| B1 | P0 | Meter errors were over-broad: any `ValueError` became client 400; malformed requests, disconnects and upstream failures emitted `request_rejected`; details could leak secrets. | `src/warden/meter.py`, `src/warden/core.py`, `src/warden/redaction.py` (new) | Added `ClientRequestError` for request validation; mapped internal ValueError to 500 `internal_error`; classified client/disconnect/upstream/internal stages; kept `request_rejected` only for deliberate scope/rate-limit refusals; redacted details. Rotation-origin refusals now return 400 client errors, not 500. | `tests/test_meter.py` covers malformed Host, disconnect, truncated upstream, injected internal failure, admission accounting and redaction; `test_meter_rotates_only_scoped_requests_and_never_falls_back_direct` passes. | verified |
| B2 | P0 | Standalone daemon did not persist launch/meter configuration; target `ensure` overwrote `meter_http`; workspace start omitted explicit flag; restart could bypass the meter. | `src/warden/cli.py`, `src/warden/daemon_config.py` (new), `src/warden/targets.py`, `src/warden/workspaces.py`, `src/warden/daemon.py` | Added private atomic `daemon.json` beside the socket (0600, strict validation), explicit CLI precedence/persistence, target/workspace explicit true/false flags, startup diagnostics and status `meter_http`/`meter_mode`/`request_meter`. CLI now refuses an unbindable socket before creating the data root or saving config. | `tests/test_daemon_config.py` (5 tests) covers round-trip/permissions/invalid config, CLI restart persistence, workspace flag and target restart; `test_daemon_command_reports_an_unbindable_socket_on_one_line` passes. Runtime target and `/run/daemon.json` verified. | verified |
| B3 | P1 | Direct vs metered routing audit needed to ensure configured HTTP-capable tools use the shared meter and never fall back direct. | `src/warden/core.py`, `src/warden/routing.py`, `src/warden/adapters/*` | Audited `_metered`/proxy routes; added `--proxy` to nomore403 and `-proxy` to httpx-waf specs and removed duplicate manual proxy additions; confirmed HTTP tools fail closed when no route exists. | Regression test `test_shared_http_meter_contracts_are_routable_without_duplicate_proxy_flags` and existing fail-closed/metering tests pass. | verified |
| C1 | P0 | Web console Host validation was syntax-only; token URL was printed/exposed in 0644 log; audit/error logs could carry secrets. | `src/warden/web.py`, `src/warden/results_view.py`, `src/warden/console_security.py` (new), `src/warden/redaction.py`, `src/warden/cli.py` | Added strict Host allowlist (loopback names/IPs plus `--allow-host`/`WARDEN_WEB_ALLOWED_HOSTS`, valid ports, reject userinfo/path/unknown), private 0600 auth URL file with rotation/removal, token-free stdout/journal, SIGTERM cleanup, and redaction. Historical `web.log` cleaned. | `tests/test_web_dashboard.py` (including `test_dashboard_auth_file_is_private_rotated_redacted_and_removed`), `test_web_operator.py`, `test_results_view_offline.py` (including offline auth file test) pass; live Host/bad-port/wrong-token/token-rotation checks pass; journal token count 0; Firefox base URL returns 401 and auth URL loads UI. | verified |
| C2 | P1 | Catalog/readiness coverage: 40 catalog entries lacked launch adapters and per-tool purpose/dependency/safety metadata, and inventory labeled them `adapter=pending`. | `src/warden/catalog.py`, `docs/warden-tool-catalog.md`, `src/warden/doctor.py`, `src/warden/planning.py` | Added exact metadata for all 40 non-adapter entries (purpose, role, safety, dependencies, reason); inventory now reports `adapter: not_applicable` for these intentional helper/ingest-only/unsupported entries (0 pending); documented support matrix; included all catalog tools in readiness as unready with explicit reasons; no fake adapters. | `tests/test_catalog_support.py` passes; inventory has 74 implemented and 40 not_applicable adapters, 0 pending; existing readiness tests pass. | verified |
| D1 | P0 | Firefox/WSL console workaround depended on Freebuff Desktop; persistent service/startup path missing; QoS root cause unverified. | `scripts/warden-console.service`, `scripts/install-warden-console.sh`, `scripts/warden-console-startup.ps1`, `scripts/warden-console-startup.cmd`, `docs/warden-wsl-console.md`, WSL systemd/runtime | Installed per-user systemd unit bound only to `127.0.0.1:8765`; enabled lingering; added Windows Startup `.cmd` entry; unit handles SIGTERM and removes auth file; documented optional localhost-only relay fallback and administrator QoS backup/check/rollback proposal (not executed). | Service active/stopped cleanly; clean stop removes auth file; Startup `.cmd` starts WSL and service; WSL `--terminate` restart test restores console and target daemon; Windows headless Firefox loads console with token URL and Marionette confirms live authenticated UI data; no new network exposure. QoS admin check blocked pending approval. | verified (QoS admin check blocked) |
| E1 | P0 | Complete regression/47-stage/DB/UI verification and full-suite stability. | tests + docs | Added/updated focused tests; verified 47-stage workflow structure via `tests/test_run_reliability_fixes.py`; reran full suite twice after fixes; inspected live logs, target metadata, candidates/results DB and console API. | All focused tests pass; two consecutive full-suite runs pass; 47-stage nodes/rows checked; DB/candidate/UI statuses agree; no critical/high defects remain. Final run details are in the progress log. | verified |

## Detailed verification plan

1. Focused unit tests for taxonomy/parsers/TLS/meter/daemon config/web/catalog.
2. Integration tests with fake binaries and local HTTP fixtures for Katana, X8,
   WAFW00F, Waymore, Arjun retry/circuit recovery, meter disconnect/upstream and
   metered route enforcement.
3. Concurrency/accounting test with multiple metered clients and shared governor.
4. Full 47-stage workflow exercised through `test_run_reliability_fixes.py` and
   existing workflow/DB/UI tests, verifying stage dependencies, skipped/blocked/
   empty states, result persistence, candidate/job/run consistency and UI/API
   views.
5. Build/install check: compile/import check in WSL (no `__pycache__` writes on
   Windows mount), fixed package installed into the runtime venv and target
   daemon restarted with persisted meter configuration.
6. Windows/WSL console: installed/started persistent service, verified systemd
   stop/restart, Startup `.cmd`, WSL restart, headless Windows Firefox access,
   logs and permissions; cleaned exposed historical token log.
7. Two consecutive complete pytest runs; exact results recorded below.
8. Temporary `.output/` helpers created for this task removed before final response.

## Windows / WSL Firefox console connectivity plan

### Confirmed state

- Mirrored WSL networking and systemd are active.
- Windows headless Firefox 161 reaches `http://127.0.0.1:8765/` directly with a
  clean profile: base URL gives the expected `401` response page, and the
  authenticated URL loads the Warden console UI.
- No QoS policy or policy registry key is visible without administrator rights.
  The proposed `firefox.exe`/DSCP 46 cause remains unverified.
- Existing workaround layers (`127.0.0.1:8790` Windows forwarder -> `8766`
  bridge -> `8765` Warden) are not used by the persistent service.

### Non-administrative persistent solution implemented

1. A WSL **user** systemd unit `warden-console.service`
   (`scripts/warden-console.service`) runs the Warden web console as the
   unprivileged `user`, bound only to `127.0.0.1:8765`, with token auth and the
   strict Host allowlist unchanged.
2. `Restart=on-failure` and systemd lingering (`Linger=yes`) start the unit at
   WSL boot without an open shell. On this host, enabling lingering required a
   one-time WSL root command; no Windows administrator rights were used.
3. A per-user Windows Startup entry (`Warden Console.cmd`) runs the copied
   PowerShell helper from `%LOCALAPPDATA%\Warden`; it boots WSL, starts
   `warden-console.service`, and waits up to 180 seconds for loopback readiness.
   `.cmd` is used because COM `.lnk` creation in Startup is rejected on this
   host.
4. Logs go to journald. The console auth URL is written only to the private
   `~/warden/run/web.url` file (0600), removed on clean stop and rotated on
   restart/workspace switch. Journal output is the token-free base URL.
5. A localhost-only relay fallback remains optional documentation only; it is
   not installed or needed.

### QoS administrator check/backup/rollback proposal (not executed)

Requires explicit user approval and an elevated PowerShell/administrator shell.
Do not run as part of non-admin repair. See `docs/warden-wsl-console.md` for the
full commands. Summary:

- Read-only check: `Get-NetQosPolicy` (Active/Persistent stores), `netsh qos
  show policy`, and `reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\QoS"
  /s`.
- Backup: `reg export "HKLM\SOFTWARE\Policies\Microsoft\Windows\QoS"
  "<backup>\qos.reg" /y` plus exported policy text/XML.
- Proposed change only if a matching `firefox.exe` DSCP 46 policy is confirmed:
  remove or disable only that named policy in `PersistentStore`.
- Rollback: import the `.reg` backup or recreate the exact policy from captured
  values, then `gpupdate /force`.
- No registry key or QoS policy was deleted, changed, or rebooted during this
  work. No admin change is made without explicit approval.

## Progress log

- 2026-12-28: Audit complete; plan written. No source edits yet. Temporary audit
  helpers confined to `.output/`.
- 2026-12-28: Implemented parser/taxonomy/TLS, meter, daemon persistence/metering,
  console security, and catalog/readiness fixes. Focused suites pass:
  taxonomy/meter/issue fixes, daemon config (5), catalog/readiness (3), web
  dashboard/operator/offline (34 + appended offline auth test), and TLS/parser
  regressions.
- 2026-12-28: Installed fixed package into `/home/user/warden/venv`, restarted
  the target daemon, and migrated `vflyorions.in` to `meter_http=true`
  (`meter_mode=shared-meter`, 230 candidates, private `daemon.json`). Cleaned
  historical exposed `web.log` to mode 0600. Removed temporary port 18765 HTTP
  server.
- 2026-12-28: Installed persistent console service, enabled lingering, verified
  Host allowlist/token rotation/auth file, and removed 8766/8790/18765
  listeners. Headless Windows Firefox checks passed (base 401 page; auth console
  UI). Added Startup `.cmd` entry after `.lnk` creation was rejected by the host.
- 2026-12-28: First full-suite run found 3 failures:
  `test_daemon_command_reports_an_unbindable_socket_on_one_line` (daemon config
  save created the data root before socket-path refusal),
  `test_meter_rotates_only_scoped_requests_and_never_falls_back_direct`
  (rotation origin refusal became 500 instead of 400), and
  `test_source_tree_has_no_pyflakes_findings` (unused imports and duplicate
  `testssl` taxonomy key). Fixed all three, added SIGTERM auth-file cleanup for
  the service, synced the runtime package, and verified focused tests: 69
  passed and 25 passed/1 skipped (static quality, web, offline, daemon config).
- 2026-12-28: Tested service stop/start via Windows Startup `.cmd` (stop removed
  `web.url`, entry restored `401` listener with mode 0600), then tested WSL
  termination/restart: port closed, no running distro, Startup entry booted WSL,
  console returned to active/401, and target daemon restored with new PID,
  `--meter-http`, shared meter, 230 candidates and results DB ready.
- 2026-12-28: Fixed all full-suite failures and reran focused checks: 69
  passed (`test_default_socket.py::test_daemon_command_reports_an_unbindable_socket_on_one_line`,
  `test_rotation.py`, `test_static_quality.py`, `test_taxonomy.py`,
  `test_meter.py`) and 25 passed/1 skipped (`test_static_quality.py`,
  `test_web_dashboard.py`, `test_results_view_offline.py`,
  `test_daemon_config.py`). Added SIGTERM-triggered auth-file cleanup to the
  online console and offline viewer.
- 2026-12-28: Windows Firefox Marionette verification passed after the WSL
  restart: title `Warden · Mission control`, selected workspace
  `vflyorions.in`, options `current`, `isolated-xss`, `vflyorions.in`, sidebar
  `LIVE`, scope enforced, 230 candidates, no `reconnecting` state. Base URL
  screenshot checks also passed.
- 2026-12-28: First post-fix full suite passed: `2580 passed, 19 skipped, 8
  warnings, 24 subtests passed in 659.52s (10:59)`, exit 0.
- 2026-12-28: Second consecutive post-fix full suite passed: `2580 passed, 19
  skipped, 8 warnings, 24 subtests passed in 633.71s (10:33)`, exit 0.
- 2026-12-28: Final runtime check after both suites: console service active on
  `127.0.0.1:8765` only, `Linger=yes`, journal token leaks 0,
  `web.url`/`daemon.json`/`web.log`/`target.json` mode 0600, target daemon
  running with `meter_http=true`, `meter_mode=shared-meter`, request meter
  enabled, 230 candidates, results DB ready; console API selected
  `vflyorions.in` and returned candidates/DB views.
- 2026-12-28: Removed all temporary `.output/` helpers created during this
  task, the leftover temporary Firefox Marionette profile, WSL `/tmp` logs for
  the temporary runs, and the temporary port 18765 HTTP server. Older
  pre-existing `.output/` artifacts were left untouched. No commit was made.
