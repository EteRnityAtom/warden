# Native execution and custom tools

Warden's public daemon now starts in native execution mode. No authorization
checkbox, path-keyword ban, HTTP-method approval, template-approval flag or native
flag allowlist is required. The old approval switches remain accepted so existing
scripts can start. Ordinary argv/type validity, process ownership, private files,
buffer capacity and job deadlines remain engineering checks.

```bash
bash freebuff.sh daemon --no-auto-setup
# A second Kali terminal, from this checkout:
bash freebuff.sh tui
```

Omit `--no-auto-setup` to check/install the toolkit. Scope filtering is off unless
you explicitly start with `--enforce-scope --scope FILE`. HTTP metering is off
unless enabled with daemon `--meter-http`, the tool's meter checkbox, evidence
capture, an authentication profile, rotation or an upstream CA bundle. Native traffic is shown as **not measured**,
never zero requests. The optional scope filter controls submitted inputs and
ingested results; it cannot intercept arbitrary native tools' recursive traffic.

Restart both daemon and TUI to load this behavior. An older daemon already holding
jobs/candidates remains its own session; save before restarting it. Source changes
cannot safely replace an old daemon's running Python objects.

## Native flags

The normal form preserves generated input/output arguments for the existing
parser, and accepts additional native flags. Unknown flags go to the executable.
Native help under F2 includes historical catalog labels, which no longer gate
native execution. A tool's own parser can still reject an invalid value.

For a complete native command, use **Exact native arguments** in the form:

```text
-Pn -sV -p1-65535 {target} -oA my-report
```

Or on the CLI:

```bash
bash freebuff.sh run nmap 127.0.0.1 --exact-args='-Pn -sV -p22,443 {target}'
```

Exact arguments replace all generated arguments, including parser-format flags.
Include the native input and output switches yourself. `{target}`, `{host}` and
`{url}` are substituted in individual argv elements. There is no shell evaluation,
so quote paths with spaces; pipes/redirection require a wrapper executable. For
built-in exact commands, relative output files use the daemon's working directory.
Changing a native output format can require a custom parser to populate candidates.

## Guided setup in the TUI

Press **F4** or **Tools (F4)**. Select an existing definition to edit, or New to
create one. The screen exposes:

1. A unique name and executable path/name.
2. Argument template; input type URL, host, local path or text; delivery through
   argv, stdin or a generated input file.
3. Output source stdout or a per-job file; lines, JSONL, JSON document, CSV, regex
   or raw output. A dotted JSON selector such as `results[*].url` identifies values.
4. Candidate kind, optional real progress regex, native flag controls and defaults.
5. Help arguments, optional installer argv and working directory.

**Test parser** uses only sample text and runs no executable. **Tool help** executes
the configured help command. **Install** runs the supplied installer commands.
**Save / select** saves the definition, reloads this workspace and opens the normal
options form. Set the tool's input override there if a local path or text is needed.
Press R on the main screen to launch only the selected tools.

Editable controls use small YAML entries:

```yaml
threads: {flag: --threads, type: int, default: 4, min: 1, max: 500}
verbose: {flag: --verbose, type: bool, default: false}
mode: {flag: --mode, type: choice, choices: [quick, full], default: quick}
```

Other controls can use `str` or `path`; `required: true` marks mandatory inputs.
Additional/repeated switches can always be entered in Native flags. Exact arguments
also work for custom tools and override their generated argv.

## CLI setup and examples

```bash
bash freebuff.sh tool-add                          # interactive wizard
bash freebuff.sh tool-add --config examples/tools/ffuf-custom.yaml
bash freebuff.sh tool-list
bash freebuff.sh tool-help ffuf-custom
bash freebuff.sh tool-test ffuf-custom --sample /path/to/sample.jsonl
bash freebuff.sh run ffuf-custom https://127.0.0.1/FUZZ -- -w /path/to/words -mc all
bash freebuff.sh tool-edit ffuf-custom
bash freebuff.sh tool-reload
bash freebuff.sh tool-export ffuf-custom /new/path/tool.yaml
bash freebuff.sh tool-remove ffuf-custom
```

Example definitions are in `examples/tools`: FFUF, local Gitleaks reports and a
stdin pipeline using `cat`. Match examples to your installed tool version and
use Tool help before execution. No example is imported automatically.

Tool definitions are private YAML/JSON in `<data_root>/custom-tools`.
Managed workspaces share their parent's definitions through `WARDEN_CUSTOM_TOOLS`;
they retain separate jobs, parsers, reports, candidates and process control.
After editing, reload each already-running workspace that should use the new
definition. New daemons load definitions automatically. Active/queued jobs retain
their original adapter, including progress, parser and successful exit codes.

## Definition contract

```yaml
schema: 1
name: my-scanner
executable: /path/to/scanner
args: ['--input', '{input_file}', '--json', '--report', '{output_file}']
input: {kind: path, mode: file}
output: {format: json, source: file, kind: finding_candidate, field: 'results[*].path'}
help_args: [--help]
success_codes: [0, 1]
install: [[pipx, install, YOUR_PACKAGE]]
auto_install: false
```

Input `path + stdin` streams the file without reading it all into memory.
Input `path + file` passes the existing path via `{input_file}`. Text/host/URL file
mode creates a private per-job file. Output file mode requires `{output_file}`;
each job gets a different path. A regex parser needs `(?P<value>...)`; progress
needs integer `(?P<current>...)` and `(?P<total>...)` captures. CSV supports headers,
custom delimiter/columns and quoted multiline fields. JSON selectors retain each
selected object's evidence, keeping distinct checks on the same file separate.

`success_codes` adds native nonzero success exits; `long_running: true` keeps a
collector running until explicitly stopped. A custom HTTP tool may declare
`proxy_flag` to opt into Warden's meter; otherwise its native traffic is unmeasured.
Setup auto-installs a missing custom executable only when its definition contains
installer argv and `auto_install: true`. Install commands have no shell expansion.

## Output retention

Each custom job captures its stdout or report file in memory. Structured formats
also produce candidates. Raw binary reports produce a downloadable report without
inventing candidates. Inspect/export with:

```bash
bash freebuff.sh tool-output JOB_ID
bash freebuff.sh tool-output JOB_ID --export /new/path/report.bin
bash freebuff.sh save /new/path/session.sqlite
```

The SQLite `job_context.data` includes the custom definition and captured report.
Report buffers hold up to 8 MB each, 128 reports and 32 MB total. Size, captured
SHA-256, truncation and eviction are explicit; export a report before it is evicted.
Structured reports over the parser bound fail visibly while retaining captured
bytes. Logs, reports and findings can contain sensitive tool output; files use the
session's private storage. Nothing becomes a verified finding automatically.

Burp, Trickest and rotation commands no longer need redundant approval switches in native
mode. Real external Burp, hosted Trickest and deployed rotation tests remain
deferred; this change does not claim those integrations have been live-verified.
