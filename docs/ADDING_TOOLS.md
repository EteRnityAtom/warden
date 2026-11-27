# Adding a tool without touching the framework

For a tool with a different CLI or output format, use **F4 → Custom tools** or
`tool-add` first. No Python adapter is needed. The guided workflow, YAML schema,
parser tests and examples are in [the custom-tool guide](custom-tools-20261115.md).
The developer plugin API below remains available for integrations requiring code.

Warden's adapters are declarative: one `ToolSpec` per tool, executed by a single
`SpecAdapter` that already handles argument validation, the scope gate, rate
reservation, stall detection, retries, candidate parsing and evidence capture.
Adding a tool is one file. It does not require editing `core.py`, the registry,
the CLI or the TUI.

## 1. Drop a file in the plugin directory

```bash
mkdir -p ~/.local/share/warden/plugins
chmod 700 ~/.local/share/warden/plugins
$EDITOR ~/.local/share/warden/plugins/myscan.py
chmod 600 ~/.local/share/warden/plugins/myscan.py
```

Loaded directories, in order:

| Directory | Purpose |
| --- | --- |
| `$WARDEN_PLUGINS` | explicit override for a shared/engagement-specific set |
| `<XDG_DATA_HOME>/warden/plugins` (default `~/.local/share/warden/plugins`) | per-user tools |

Files starting with `_` are ignored, so keep drafts and helpers there.
Directories and files must be owned by the current user and must not be group
or world writable; symlinked plugin files are rejected. Store trusted plugins
in the WSL filesystem, where these permissions can be enforced. Plugins execute
Python with daemon privileges; validation is not a sandbox.

## 2. Export `SPECS`

```python
from warden.adapters.base import ParsedLine
from warden.adapters.spec import ToolSpec, http_url

SPECS = (
    ToolSpec(
        name="myscan",                                  # CLI name: warden run myscan <target>
        binary="myscan",                                # what actually gets executed
        argv=lambda target, options, rate_cap: [
            "myscan", http_url(target, "myscan"), "--rate", str(options["rate"]),
        ],
        parse=lambda line: ParsedLine(line.strip()) if line.strip() else None,
        options=frozenset({"rate"}),
        http=True,                                      # active HTTP: scope + sensitive-endpoint gate
        proxy_flag="--proxy",                           # only if this native route is reviewed
        notes="one line per endpoint; rate is native (-rl)",
    ),
)
```

`SPECS` must be a tuple, even for one tool. Any number of tools can live in one
file or across several.

### The contract

- `name` - lower-case letters, digits, `_` or `-`, at most 32 characters, and not
  already used by a built-in adapter. A plugin cannot shadow `nmap`.
- `binary` - the executable the adapter runs, without spaces. It must be the
  real name (`kiterunner` runs `kiterunner`), not a differently named shim.
- `argv(target, options, rate_cap) -> list[str]` - a validated argument vector.
  Never a shell string, never `shell=True`. Raise `warden.core.Rejected` for an
  unusable request; the job then fails cleanly instead of launching.
- `parse(line) -> ParsedLine | None` - return `None` for anything that is not a
  candidate. A parser that accepts banner lines will flood the candidate buffer.
- `options` - the option names your argv reads. `rate` is present whenever the
  controller reserves capacity; a spec without `rate` must reserve exactly 1.
- `option_meta` - typed form descriptions for custom option names. Standard
  names use `OPTION_META` from `warden.adapters.spec`. Unknown names must have
  an `OptionMeta`; plugins with missing/invalid metadata are rejected. The TUI
  derives selection/edit forms from this same contract. Required fields and
  declared bounds are validated again by `SpecAdapter` before building argv.
- `http=True` - set it for every tool that sends requests to the target. It
  enables the scope gate and the sensitive-endpoint guard before launch.
- `stdin=True` - the tool reads its target from stdin instead of argv.
- `stdin_kind="url"` - pass the full URL instead of a bare host. This enables
  the controller's bounded URL-list DAG API; the CLI currently exposes KXSS.
- `proxy_flag` / `proxy_env` / `proxychains` - declare only a transport actually
  reviewed for the tool. An active HTTP adapter without a supported route is
  rejected. Do not mark a real HTTP client `http=False` to evade the meter.
- `nonzero_ok` - exit codes proven by execution to mean "scan finished". Do not
  add a code because it looked plausible.
- `rate_unit="packets"` - masscan-style packet-rate scanners. Not for HTTP tools.
- `long_running=True` - collectors that never exit on their own (interactsh).
  No stall verdict, no wall-clock timeout, no retry.
- `progress_re` - optional regex with two groups (`current`, `total`) when the
  tool prints its own progress.

### Custom flags in the TUI

Import `OptionMeta` from `warden.adapters.spec`, declare the custom option in
`options`, and provide matching metadata, for example
`option_meta={"depth_limit": OptionMeta("int", "Depth limit", maximum=8, required=True)}`.
Supported kinds are `int`, `bool`, `choice`, `str` and `path`; choices use a tuple
of strings. A directory path requires `directory=True`. Read and honor the option
in `argv`; advertising an option without using it is an adapter bug. Use bounded
defaults and explicit argv entries, never a shell string or arbitrary flag field.

Restart both the daemon and TUI after changing trusted plugins; loading is not
hot-reload. Run `warden plugins` to inspect load failures and a real authorized
`warden smoke TOOL TARGET` to check the route/parser. Custom Python plugins have
operator privileges and do not gain a safe automatic installer merely by being
registered. Install their reviewed binaries/dependencies separately. Plugins
appear in the roster and inherit the form without editing TUI code.

### Classifying a hit

`kind` comes from the parsed event type, so a hit-only tool must say so:

```python
ParsedLine(target, {"line": line}, "VULNERABILITY")
```

Without it, a URL-valued hit lands as `endpoint`, and `candidate-verify` (which
only accepts `finding_candidate`) will reject it.

## 3. Verify it by running it

Presence on `PATH` is not compatibility. Run the tool against an authorised lab
target and record the verdict:

```bash
warden smoke myscan http://127.0.0.1:8080 --expected endpoint
warden adapters        # shows verified vs unverified and the evidence
```

A tool stays `unverified` until a smoke run actually produced the expected
candidate kind. That is deliberate: the framework never claims a tool works
because a file exists.

## What is checked for you

- A broken plugin file is skipped with a warning; the registry, daemon and every
  other adapter keep working.
- Duplicate, shadowing, malformed or non-`ToolSpec` declarations are reported as
  problems instead of being loaded half-way.
- The scope gate, rate reservation, stall watchdog, retry/backoff, ANSI
  stripping, candidate deduplication, save/export and coverage bookkeeping all
  apply automatically.
- Supported HTTP traffic passes the shared request meter. TLS/raw-packet/native
  DNS controls are separate. Evidence capture is opt-in and needs a mediated
  HTTP route; adapter presence does not imply exact request attribution.

Inspect what loaded, and why anything was rejected:

```python
from warden.adapters.registry import plugin_report
print(plugin_report())
```
