# URL and parameter triage

Warden's triage stage is a local, no-traffic transform. It normalizes collected
URLs, groups them by endpoint/parameter/host, classifies parameter names into
attack-routing buckets, and separates static file extensions such as `.zip` and
`.png`. Buckets are **routing hints only**: a match never proves a vulnerability
and never launches a check by itself.

## Parameter catalog

The persisted catalog is:

`src/warden/data/param-catalog.json`

It is loaded by `warden.param_catalog` and merged with the small reviewed
defaults in `warden.triage`. The JSON records:

- source names and URLs for PortSwigger Web Security Academy, SecLists'
  `burp-parameter-names.txt`, and PayloadsAllTheThings;
- parameter names for `sqli`, `xss`, `ssrf`, `redirect`, `traversal`, `xxe`,
  `crlf`, `nosql`, `idor`, `ssti`, `cmdi`, and the `generic` fallback;
- extension families for images, archives, documents, scripts, styles, fonts,
  media, backups, and configuration files.

The read-only backend route is:

```text
GET /api/param-catalog
```

It returns source attribution, labels, parameter lists, extension lists and
counts. The catalog is package data, so it is available without a separate
database or network call. Extend the JSON when a local engagement needs more
names; keep the source and heuristic nature visible.

## `url-triage` options

| Option | Meaning |
| --- | --- |
| `unique` | `url`, `endpoint`, `param` or `host` grouping |
| `params_only` | keep any candidate (endpoint or finding) whose HTTP(S) URL has at least one query parameter; numeric/blank-valued keys count, a lone `?` does not, and fragment query strings are included |
| `bucket` | `all` or one of the attack routing buckets |
| `extension` | exact suffix (`.zip`, `png`, `tar.gz`) or family (`archive`, `image`, ...) |
| `exclude_static` | drop image/archive/document/script/style/font/media/backup/config URLs |
| `drop_tracking` | remove common analytics parameters |

The summary returned by a triage stage also contains `extension_counts`,
`extension_families`, `static_count`, `parameterized`, `endpoint_count`,
`bucket_counts` and bounded `extension_samples`. The run-progress API exposes
the same fields for each triage node.

## Workflow handoffs

The pipeline validator keeps kind selection explicit. At execution time,
`pipelines.adapt_input` handles the small syntactic conversions that otherwise
make valid combinations fail:

- a crawler URL such as `https://host:8443/path` becomes `host` for DNS/port
  adapters;
- a service row such as `127.0.0.1:8443` becomes an HTTP URL for HTTP/TLS
  adapters;
- `url-triage` is left untouched because it has an explicitly URL-only
  contract.

Examples that are checked against loopback labs:

```text
katana                         # one tool
ffuf -> katana                 # discovered directories feed the crawler
katana -> sslscan              # crawled TLS origin feeds host:port TLS scan
katana -> url-triage           # endpoint/parameter/extension sorting
```

`gau` needs a DNS domain (it queries archive providers), so a loopback IP cannot
exercise it. Its Warden adapter and preview are validated separately; passive
providers should be used only for an authorized domain.

## Safety

Use `hackerone.com` as a target only through an explicitly authorized program
scope, never by treating the public site as an open scan target. The CLI's
HackerOne scope import is for a scope export you are authorized to use; it does
not grant authorization by itself.

## PortSwigger parameter-attack playbooks

`src/warden/data/param-attacks.json` is a read-only, PortSwigger-derived
verification aid for the parameter-driven classes used by triage. It records,
for each class, the official Academy topic and representative labs, the input
shapes (query, form, JSON, XML, fragment or path), detection signals, safe
validation boundary, common false positives, and the reviewed Warden tool or
manual step used next. The current entries are SQLi, NoSQLi, command injection,
SSTI, XSS, path traversal, XXE, SSRF, open redirect, CRLF/header injection,
IDOR and server-side parameter pollution/HPP.

```text
GET /api/param-attacks
```

The endpoint is local and read-only. It is not a payload collection and never
causes a request. The important PortSwigger distinction is preserved: XXE is
usually an XML-body problem, some NoSQL/command/SSTI cases are body-driven,
DOM XSS/open redirect can use a fragment, and CRLF has no dedicated
query-parameter Academy lab. A triage bucket is therefore a routing hint, not a
claim that every URL in it is vulnerable.

## All-tool compatibility matrix

```text
GET /api/tool-compatibility
```

This local endpoint returns every ordered pair of registered launchable
adapters after the virtual `url-triage` stage, with the detected output kind,
consumer input kind, representative value, adapted value, status, and a reason.
It is a **contract-shape** matrix: it never starts a subprocess, opens a socket
or sends traffic. Statuses are `compatible`, `compatible_with_parameter_filter`,
`requires_parameterized_endpoint` and `incompatible`; blocked adapters and
long-running collectors are listed with an exclusion reason. Use
`pipeline-preview` and an authorized smoke/run for readiness and execution
evidence; the matrix is the preflight view, not a substitute for running every
binary pair.
