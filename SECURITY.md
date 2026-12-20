# Security policy

## Reporting a vulnerability

Report privately through GitHub's advisory form:

https://github.com/EteRnityAtom/warden/security/advisories/new

Use that form rather than a public issue: an open issue tells every other
operator about the problem before a fix exists. If the form is unavailable,
open an issue that says only that you have a private report, with no details,
and wait for a reply.

Useful reports name the Warden version or commit, the distribution (for example
Kali, Ubuntu, Fedora, or Kali WSL2, and the Python version), the exact command
or TUI path involved, and what happened against what you expected. A reproduction against a lab target or a
local fixture is worth more than a description.

Test only against systems you own or are explicitly authorized to test. Warden
is built for authorized engagements; a report that depends on traffic sent to
someone else's infrastructure cannot be reproduced here.

## Supported versions

Only the latest release and the tip of `main` receive fixes. Warden is alpha
and pre-1.0: there are no backports to older tags.

## In scope

Problems in Warden itself:

- The daemon's local surface: the loopback bind, the `Host` and
  `Origin`/`Sec-Fetch-Site` checks, and the per-process bearer token that the
  web console URL carries.
- Scope enforcement: a request that leaves the configured scope while it is
  enforced (`--scope FILE` with `--authorized`, or `--enforce-scope`), or a
  scope file that can be bypassed rather than rejected.
- Native argument handling: values that escape a tool's intended argument
  boundary, write outside the run's workspace, or reach a command line that the
  operator did not compose.
- Workspace and data-root handling: one workspace reading or overwriting
  another's files, or a data root that is accepted when it should be refused
  (a relative `XDG_DATA_HOME`, for example).
- The web console and its local REST API, including any state-changing route
  that does not require the token.
- The published artifact: a released wheel that contains readable Python
  source, or one that does not install and start in a clean environment.

## Out of scope

- Findings in a third-party system. Warden is an authorized-engagement tool;
  a report about a target belongs to that target's owner, not here.
- Tool output being wrong, incomplete, or not flagged as a finding. Warden
  collects candidates for manual review and never claims a verified
  vulnerability on its own.
- Missing detection rules, wordlists, payloads or tool coverage.
- Anything that requires an already-compromised host: the daemon and the tools
  it launches run with the operator's own privileges.

## Response

This is an alpha maintained by one person, on a best-effort basis. The target
is an acknowledgement within about a week and a fix as a normal commit plus
release, with no guaranteed timeline. There is no bug bounty. If you plan to
publish a write-up, say so in the report so the fix can land first.
