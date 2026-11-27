# Payload wordlists and FFUF request templates — 2026-11-14

This update applies to the Freebuff checkout. Existing terminal/TUI processes
must be reopened after the daemon refresh to load the updated option schema.
Only explicitly selected tools are launched. Nothing in this update enables
automatic fan-out to other tools.

## Wordlists

The old whole-file path blacklist incorrectly treated HTTP payload lists as
directory names. FFUF, Feroxbuster, Dirsearch, Gobuster, Wfuzz, Arjun and x8 now
accept their native input text, including percent escapes, query text, traversal
strings, punctuation and sensitive-looking words. The file is not rewritten.
Regular-file checks, cancellation, change detection, bounded line lengths and
tool-specific parameter/chunk checks remain. DNS inputs retain DNS validation.

The reported `/home/user/wordlist/aspxorwa` passes preflight unchanged. The
preflight creates no jobs and sends no target requests. Native tools may reject
individual malformed HTTP/DNS/header values; accepting a file cannot make every
possible byte sequence a valid protocol message.

Scope and aggregate rate enforcement apply to generated HTTP requests. A
sensitive account/admin/action URL is held individually unless the operator
enables **Explicitly approve sensitive HTTP paths for this run** for that selected
tool (`--sensitive-approved` on the CLI). Holds appear in job detail and are
excluded from candidates; a proxy policy response is not target evidence.

## Choose the FFUF position

Set the normal Target, select FFUF and use **FFUF URL template (uppercase FUZZ)**
or the native `-u` field. Uppercase `FUZZ` is FFUF's substitution keyword.

| Location | URL/header/body template |
| --- | --- |
| Directory/path | `https://example.com/FUZZ` |
| Nested path | `https://example.com/api/FUZZ/details` |
| Query value | `https://example.com/search?q=FUZZ` |
| Hostname | `https://FUZZ.example.com/` |
| Virtual Host | URL of the scoped server plus `-H "Host: FUZZ.example.com"` |
| Request body | URL `/submit` plus `-d "q=FUZZ"` |
| Other header | `-H "X-Test: FUZZ"` |

Hostname/virtual-host generation requires the corresponding wildcard scope.
Both the connection destination and a custom Host are checked independently.
Custom Host cannot be combined with an origin-bound auth profile or a rotation
provider that cannot preserve it. Framing/credential headers remain managed.

A body defaults to POST and requires the separate method approval checkbox.
An explicit GET body retains GET. Recursion requires a path URL ending `/FUZZ`
without body or Host fuzzing. If no template includes FUZZ, ordinary directory
enumeration still appends `/FUZZ` to the target.

Example native flags, entered in the FFUF options dialog:

```text
-w /home/user/wordlist/aspxorwa -u https://hackerone.com/FUZZ -t 2 -mc 200,301
```

To fuzz authorized subdomain labels instead, use a label wordlist and
`-u https://FUZZ.hackerone.com/`, with `*.hackerone.com` in the daemon's scope.
These are configuration examples; this verification pass did not scan the
public engagement target.

## Correct native behavior

The standalone comparison caught HTTPX normalizing dot segments and quoting
payload characters differently from FFUF. A transport using public httpcore
APIs now preserves the admitted request-target bytes, while retaining the
validated connection authority, TLS/proxy handling and scope gate. HTTPS
origin-form double slashes are preserved too.

Repeated `-H` values retain their contents, including commas. Body/header inputs
sharing one URL remain distinct candidates; the runtime FFUFHASH nonce does not
create duplicate candidates. Virtual-host evidence includes the actual Host.

The broader comparison found that NoMore403 could exit successfully without
its payload directory. Seven pinned v1.4.0 data files, their SHA-256 manifest
and upstream license now ship with Warden. The adapter supplies their absolute
path, parses the observed live status/length/payload rows, ignores the baseline,
and binds header payloads to the submitted target. `--technique` exposes the
reviewed read-oriented technique set. The tested path-case run passed both
standalone and through the meter.

## Verification and remaining limits

* Full suite: **1,267 tests and 24 subtests passed**; Ruff and whitespace checks
  passed for the changed code.
* Native input: **5,384 cases across 332 controls** passed for all 53 target
  adapters. These are syntax/contract checks, not proof of every flag combination.
* TUI: **50 forms accepted**, **3 intentional gates**, **0 run requests** from
  applying options. The actual TUI/IPC/FFUF test produced four candidates and
  four measured requests in each of path, query and body mode.
* Independent hand-written native FFUF commands matched Warden's origin records
  in eight cases: HTTP path/query/body/hostname/virtual-Host/header and HTTPS
  path/query. Sensitive holds were excluded from results.
* The full roster comparison reviewed **55 tools** (53 target adapters plus two
  source scanners): **39 positive paired runs**, **12 environment-dependent
  cases**, **3 intentional gates**, and **1 inconclusive Masscan loopback run**.
  Except for the independent FFUF comparison, standalone argv comes from the
  reviewed adapter contract; those runs bypass Controller, meter and ingest.
* Separate positive Warden proofs passed for KXSS URL-list input, Subzy HTTP/TLS
  takeover behavior and both source scanners. These supplement the paired
  matrix; they do not turn a missing standalone comparison into a paired pass.
* The refreshed registry has **41 verified / 14 unverified** adapters, with 26
  measured HTTP proofs and two native percentage-progress proofs. Remaining
  tools report activity/output/elapsed status. The wheel installed in a new
  isolated venv, passed `pip check`, and verified its seven packaged NoMore403
  data files. A complete clean-Kali toolkit installation remains separate.

| Remaining group | Tools or integration | What is still needed |
| --- | --- | --- |
| External providers / credentials / OOB | Amass, ASNMap, Assetfinder, CTFR, GAU, Interactsh, Subfinder, URLfinder, Waybackurls, Waymore | A suitable provider/API/OOB environment and positive live output |
| Dedicated native comparison | KXSS, Subzy | Warden positive proofs exist; the general paired runner leaves these separate |
| No loopback positive output | Masscan | A suitable routed lab/network and confirmed service output |
| Existing intentional gates | cloud_enum, Kiterunner, Smuggler | Their documented resource-scope or traffic-mediation adapter work |
| Explicitly deferred | Hosted Trickest, real Burp MCP, deployed IP rotation | Operator-provided live environment; no new verification claim |

Machine-readable evidence is in `reports/ffuf-native-comparison.json`,
`reports/ffuf-templates-tui.json`, `reports/native-vs-warden.json`,
`reports/all-native-inputs.json`, `reports/all-tui-native-forms.json` and
`reports/fuzz-template-tests.xml`. Proof badges remain dependency-fingerprinted;
changing execution code invalidates older proof instead of silently retaining it.
