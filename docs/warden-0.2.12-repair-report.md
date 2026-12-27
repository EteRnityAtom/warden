# Warden 0.2.12 reliability repair report

Date: 2026-12-27

## Investigation limits

- Run `06111b75acd5` is not present in the live WSL workspace, database, or logs, so its full execution history could not be replayed or inspected directly.
- Work was driven by the reported run statistics, full source inspection, adapter/protocol contracts, controlled fake-binary tests, and a limited live check against the authorized target `vflyorions.in`.

## Implemented fixes

- **DNSX:** added safe defaults and ceilings (25/5 defaults, 200 RPS / 20 threads ceilings; workload archetypes use 25/5), 200-name batches, generated-name validation/normalization, pre-execution batch validation, adaptive rate/thread halving on network retries, adaptive learning that records the post-throttle rate without double-halving, partial result preservation, DNS response accounting (NOERROR/NXDOMAIN/NODATA/SERVFAIL/dropped), and distinct network/rate-limit classification.
- **SSLscan:** rejects plain HTTP and port 80 targets before execution, keeps bounded timeout flags, filters pipeline inputs to HTTPS non-80 endpoints before scheduling, preserves successful rows alongside timeout failures, and reports the filtered-input reason when no TLS inputs remain.
- **Waybackurls:** ignores whitespace-only output as valid no-result, accepts valid URLs and bare hosts, rejects malformed non-empty records, and keeps blank lines separate from malformed records.
- **WAFW00F:** preserves parsed CSV detections when individual probes fail, emits partial-failure events, and only fails a job when request failures leave no usable results.
- **Arjun:** removes the false automatic rate-limit classification for generic timeout hints, keeps HTTP 429 patterns distinct, uses conservative default threads/rate (5/20; 1 thread under stable mode), enables `--stable` only on explicit request or network retry with throttling, and distinguishes timeouts from confirmed rate limiting.
- **Circuit breaker:** tracks failure counts and circuit-open monotonic timestamps in controller state and crash snapshots, supports half-open recovery after cooldown, clears on success, and reports half-open state in health views.
- **Katana:** removes unlimited default depth and concurrency, defaults to depth 3 and conservative rate/threads (25/10; ceilings 150/30), supports explicit `depth=0`, retries network failures with reduced rate/threads and backoff, ignores expected JSON error/timeout records, and preserves partial crawl results.
- **Passive discovery / Waymore:** adds bounded provider retries with backoff for 429/transient responses, isolates provider failures, preserves successful provider output, marks exit-0-with-429-no-output runs as failures, and makes provider warnings visible on the stage.
- **Request meter:** normalizes host comparison (case/trailing dot and omitted port tolerance), separates client request `ValueError` telemetry from upstream errors, includes category/host/requests/detail in events, and returns 502 for upstream failures.
- **Parsing:** tool-specific validation/noise filters for dnsgen/alterx names, hakrawler non-HTTP schemes and banners, katana JSON errors, waymore provider status lines, SecretFinder narration, X8 status rows, and Waybackurls malformed records.
- **Pipeline/status:** TLS and DNS filtering before scheduling, sslscan added to origin-collapsing stages, partial failures separated from complete failures, stage dependency blocking for failed upstream stages, empty stages distinguished from failures, and provider warnings attached without discarding collected URLs.
- **Finding verification/UI:** evidence-based confidence (high/medium/low/unknown) and priority, verification state and manual-review flags, duplicate observations, structured proof records on `candidate_verify` with scope/evidence checks, persisted group updates, and console rendering of confidence/verification/meter telemetry.

## Regression tests

- Added `tests/test_issue_repair_fixes.py` with 18 regression tests covering DNS defaults/retries/partial failures, generated-name filtering, SSLscan protocol/pipeline filtering, Katana partial/retry behavior, Waybackurls blanks/malformed lines, WAFW00F partial CSV results, Arjun timeout-vs-rate-limit classification, circuit half-open recovery, Waymore provider isolation, meter errors/accounting, pipeline empty-vs-blocked stages, finding confidence/verification persistence, and UI/static field checks.
- Updated existing expectations for intentional safe defaults in `tests/test_core.py`, `tests/test_stage_batching.py`, and `tests/test_workflow_archetypes.py`.

## Verification results

- Post-review affected suite (16 test files after cleanup): `359 passed, 8 subtests passed` in 138.00s.
- Full suite run 1 (before review cleanup): `2563 passed, 19 skipped, 24 subtests passed` in 635.37s.
- Full suite run 2 (consecutive, before review cleanup): `2563 passed, 19 skipped, 24 subtests passed` in 630.76s.
- All runs used `PYTHONDONTWRITEBYTECODE=1` and the WSL venv; `__pycache__` on the Windows mount is not writable, so `compileall` is not usable there (pytest imports succeed).

## Limited live validation

Run through the patched controller in an isolated temporary workspace with native tools and low rate limits (no live daemon state touched):

- `dnsx vflyorions.in`: succeeded, 1 asset candidate.
- `httpx https://vflyorions.in/`: succeeded, 1 endpoint candidate.
- `sslscan https://vflyorions.in/`: succeeded, 1 service candidate; 2 request failures preserved, 0 parse failures.
- `wafw00f https://vflyorions.in/`: succeeded, 1 observation, 0 candidates.
- `katana https://vflyorions.in/` depth 1, low rate: succeeded, 19 endpoint candidates and partial-failure accounting (559 request failures) preserved, 0 parse failures.
- `waybackurls vflyorions.in`: succeeded, empty result (0 candidates, 0 parse failures).
- SQLite persistence: 22 candidates (1 asset, 20 endpoints, 1 service), 0 finding groups; candidate and view responses agreed.

## Blocked / not verified

- Original run `06111b75acd5` replay is blocked because its live records are absent.
- The full 47-stage pipeline was not run against the production target to avoid aggressive repeated scanning.
- Browser UI rendering was not manually inspected; UI checks are static JS assertions plus controller/database view consistency.
- `arjun` and `waymore` were not live-scanned for this limited pass (Arjun can generate high request volume; Waymore is subject to provider rate limits). Their fixes are covered by controlled regression tests.
