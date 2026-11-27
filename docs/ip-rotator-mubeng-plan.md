# IP rotator on mubeng: implementation plan

## Goal

Keep the top-bar **IP rotator** control, but make `mubeng` the rotation engine.
Warden keeps owning the untrusted part it can verify (find public lists, parse
them safely, prove each proxy's exit IP), and mubeng owns the part it is built
for: a loopback HTTP proxy that rotates the upstream proxy per request.

Operators still start and stop rotation explicitly. A stopped rotator is never
used by a job, and stopping it also stops the mubeng process.

## Architecture

```
GitHub raw lists (12 repositories)
        │  httpx GET, 2 MB cap per source, no redirects beyond 3
        ▼
parse http(s)/socks5 host:port only
        │  reject private, loopback, reserved, malformed, hostnames
        ▼
validate through the proxy itself
        │  GET http://api.ipify.org?format=json -> global exit IP + latency
        ▼
live pool (latency sorted, capped)
        │  private proxies.txt (0600), in-place rewrite
        ▼
mubeng -a 127.0.0.1:<ephemeral> -f proxies.txt -r 1 -m random \
       -t 30s --rotate-on-error --max-errors 3 --watch
        │  HTTP proxy listener on loopback only
        ▼
job option rotate_ip=true
        │
        ├─ plain HTTP in a metered job -> mubeng gateway (per-request rotation)
        └─ HTTPS in a metered job, or any native job
              -> one validated pool proxy for the run (end-to-end TLS)
```

### Why mubeng owns rotation

* It rotates plain-HTTP requests per request (`-r 1`) and can switch to the next
  proxy after an upstream error (`--rotate-on-error`).
* It accepts mixed HTTP/HTTPS/SOCKS5 upstream schemes from one pool file.
* It can watch the pool file (`--watch`), so a revalidation does not need to
  restart the listener and break in-flight jobs.
* The listener is plain HTTP, so `http://127.0.0.1:<port>` is the single proxy
  URL every adapter already understands.

### Why Warden still validates

mubeng's checker proves a proxy can reach mubeng's own check target, but Warden
needs the actual exit IP for the console and must reject entries that resolve to
local/private infrastructure. Warden therefore validates before writing the
pool file: only proxies that answer through themselves with a **global** exit
IP are handed to mubeng.

## Process and state

* `IpRotator` (daemon lifetime, like monitors) harvests, validates and owns a
  `MubengGateway`.
* Gateway port is allocated once from the loopback ephemeral range and reused
  across restarts, so proxy URLs already baked into a running job stay valid.
* Pool file and log live under the private Warden data root
  (`mubeng/proxies.txt`, `mubeng/mubeng.log`), mode 0600. The log is truncated
  on each launch and only its tail is reported.
* mubeng runs with `start_new_session=True`, stdin closed, stdout/stderr to the
  private log. Stop terminates the process; a crashed process is restarted only
  if it had already become ready, at most every 10 seconds.
* Empty validation result keeps the previous validated pool usable and reports
  the miss instead of handing mubeng an empty file.
* If `mubeng` is missing, start fails immediately with an actionable setup hint
  and no harvester task is left running.

## API and UI

State additions (additive to the existing rotator JSON):

```json
{
  "engine": "mubeng",
  "proxy": "http://127.0.0.1:41234",
  "gateway": {
    "state": "running", "running": true, "binary": "/…/bin/mubeng",
    "version": "mubeng version …", "proxy": "http://127.0.0.1:41234",
    "pid": 1234, "rotate_after": 1, "method": "random",
    "proxies": 42, "restarts": 0, "exit_ip": "203.0.113.10",
    "https_egress": "validated proxy per job",
    "jobs_ok": 3, "jobs_failed": 0, "log": "/…/mubeng/mubeng.log",
    "last_error": ""
  }
}
```

* Top bar keeps the existing start/stop button and now labels unavailable
  gateway states (`starting`, `failed`) instead of implying rotation works.
* Rotator page gains a **mubeng gateway** panel: listener URL, pid, rotation
  policy, proxies handed over, last probed exit IP, binary/version, log path,
  restart count and last error.
* Existing actions `iprotator-start`, `iprotator-stop`, `iprotator-refresh` and
  routes `/api/iprotator` are unchanged.
* Jobs opt in with `options.rotate_ip: true` exactly as before; the assigned
  proxy is now the loopback gateway instead of one upstream proxy.

## Installation

Add `mubeng` to the extended setup Go specs pinned at `v0.23.0` (the reviewed
tag). `bash freebuff.sh setup --profile extended` installs it, along with the
rest of the extended roster, into Warden's managed bin directory. The default
`auto` profile only visits scan adapters, so the rotator reports the exact
command to run when the engine is absent. The rotator resolves `mubeng` from
`PATH` first and then from `managed_bin()`.

## Security rules kept

* Listener binds `127.0.0.1` only. Never a wildcard/`0.0.0.0` address.
* No proxy credentials are accepted from lists; only unauthenticated
  `ip:port` entries.
* Private, loopback, link-local, multicast and reserved addresses are rejected
  before any connection, so Warden cannot be turned into a relay into its own
  host or LAN.
* Public proxies are untrusted and can observe or modify traffic; the console
  warning stays.
* Rotation remains per-job opt-in; no automatic scan uses it.
* Destination TLS verification stays on. mubeng's HTTPS path is a TLS-intercepting
  goproxy with `InsecureSkipVerify` and a non-compliant CA, so Warden never sends
  HTTPS through it.

## Why HTTP and HTTPS are split

mubeng's proxy server answers CONNECT with `goproxy.MitmConnect` and its upstream
transport sets `InsecureSkipVerify: true`. Trusting its ephemeral CA would both
lose destination authentication and fail in OpenSSL clients (the CA lacks a key
usage extension). Warden therefore uses mubeng only for plain-HTTP requests:

* **Metered jobs:** the meter keeps two upstream clients. `http://` requests use
  the mubeng gateway (per-request rotation); `https://` requests use one
  validated pool proxy assigned to the job, with normal verification.
* **Native jobs:** only the validated pool proxy is passed, so native HTTPS
  tools keep end-to-end TLS. mubeng is not used because a native HTTP request
  that redirects to HTTPS would otherwise hit the intercepting listener.
* **Fuzzing:** the raw-payload transport picks the TLS-safe proxy when the seed
  URL is HTTPS.

This is a deliberate limitation, stated in the console and documentation. If
mubeng adds a raw CONNECT mode, the gateway can cover HTTPS too.

## Failure modes

| Failure | Behavior |
| --- | --- |
| A source is down | Counted per repository; other sources still load |
| All candidates dead | Previous validated pool is kept, error is reported |
| mubeng missing | Start fails with `freebuff.sh setup` / `go install` hint |
| Port taken / mubeng exits on start | Gateway state `failed`, bounded stderr tail shown |
| HTTPS request | Uses a validated pool proxy; mubeng is not involved |
| mubeng crashes after ready | Restarted with the current pool; restarts counted |
| Pool refresh | `proxies.txt` rewritten in place; `--watch` reloads it |
| Job fails through a proxy | mubeng rotates on error; the job still reports its own failure |

## Test plan

* Parser: schemes, duplicates, IPv6, private/loopback/malformed rejection.
* Gateway: argv uses loopback, private pool file and `-r/-m/--watch`; pool file
  is written with the expected entries; start/stop transitions with an injected
  spawn/probe; no real network or binary.
* Rotator: harvest + validate + start gateway without network; live pool and
  gateway URL exposed; stop stops the gateway.
* Controller: opt-in submission receives the loopback URL, retries reuse it,
  an empty or stopped rotator is rejected.
* Source failures never stop the loop.
* Console assets: new gateway panel ids exist and the script references only
  known ids; no inline handlers/localStorage/innerHTML.

## Out of scope

* HTTP/SOCKS listener on a non-loopback interface.
* Authenticated upstream proxies (mubeng supports them; Warden's parsers do not
  accept credentials yet).
* Automatic reuse by jobs that did not opt in.
* Persisting the pool across daemon restarts.
* Per-request HTTPS rotation. mubeng can only do that by intercepting TLS, which
  Warden deliberately does not use; HTTPS rotates once per job instead.
