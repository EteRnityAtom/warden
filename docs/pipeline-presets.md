# Named pipeline presets

Presets save pipeline configuration, not results or credentials. The CLI, TUI and
local web console share the operator's private `<data-root>/presets` library.
Each preset is a bounded JSON data file; YAML files can be imported. No template,
shell program or downloaded workflow is evaluated when a preset is saved.

```bash
bash freebuff.sh preset-save web-check examples/pipelines/local-web.yaml
bash freebuff.sh preset-list
bash freebuff.sh preset-show web-check
bash freebuff.sh preset-lint web-check --target http://127.0.0.1:8000/
bash freebuff.sh preset-preview web-check --target http://127.0.0.1:8000/
bash freebuff.sh preset-run web-check --target http://127.0.0.1:8000/
bash freebuff.sh preset-remove web-check
```

`preset-lint` and `preset-preview` call the same daemon preflight as
`pipeline-preview`: they report dependencies/options/argv without launching
tools or creating jobs. `preset-run` starts only the pipeline's explicitly
listed stages. Inspect its returned run ID with `run-progress ID` or stop it
with `run-stop ID`. Results remain in the daemon until an explicit save/export.

Save a changed file under an existing name using `preset-save NAME FILE
--replace`; replacement never happens implicitly. Presets may omit `target` to
serve as reusable templates. Such a preset cannot run until an explicit target
is supplied. Stored targets can also be overridden. Known typed file options
(including wordlists, resolver lists, templates and custom path controls) are
made absolute relative to the imported pipeline file. Asset aliases such as
`@trickest/...` are retained. Paths embedded inside raw native/exact argument
strings remain literal; use absolute paths there.

## Saved tool defaults and per-stage flags

A stage inherits the operator's saved defaults for its tool. Before preview and
before launch, every node is merged with `<data-root>/tool_defaults/<tool>.json`
and the node's own `options` win, so a workflow only lists what this engagement
changes:

```yaml
nodes:
  - id: dirs
    tool: ffuf
    input: target
    output: endpoint
    options: {}                 # inherits the saved wordlist
  - id: dirs-smaller
    tool: feroxbuster
    input: target
    options:
      wordlist: '@quick-hits'   # replaces only the saved wordlist
      threads: 40
```

The TUI option dialog's **Save as default** and the web console's tool defaults
store the same file, and both forms prefill from it. A single-tool launch
(`warden run TOOL TARGET`, and the web console's Run tool action) reads the same
defaults; `prepare-run` merges identically, so a prepared plan still matches its
run. Defaults never bypass anything: the merged object goes through the ordinary
preview and submit validation, so scope, rate caps, readiness and argv limits
still apply. A saved `rate` above the current daemon's cap is dropped for that
launch (the controller's own rate applies) instead of failing every run, and a
saved default that no longer validates (a deleted wordlist) is ignored so the
launch fails on the option it actually lacks.

### Custom flags inside a workflow

A stage accepts the same options as the tool's form plus two escape hatches:

* `native_args` — reviewed native spellings, as a string or a list. Warden's
  native-flag mapper translates them into adapter controls, rejects unknown or
  Warden-owned switches, and keeps scope/rate/wordlist checks in force. A flag
  given here replaces the saved default for that control (`-w other.txt` beats
  the saved wordlist instead of conflicting with it).
* `exact_args` — a complete argv for native mode, with `{target}`, `{host}` and
  `{url}` substituted. Scope and the target contract are still enforced, but
  the adapter's argv builder is bypassed, so Warden cannot parse the output.

```yaml
nodes:
  - id: dirs
    tool: ffuf
    input: target
    output: endpoint
    options:
      native_args: -mc 200-399,403 -fc 429 -H "X-Forwarded-For: 127.0.0.1"
  - id: dirs-by-hand
    tool: ffuf
    input: target
    exact_args: ffuf -u {url} -w /home/user/OneListForAll/onelistforallshort.txt -mc all
```

A wordlist passed inside `native_args` or `exact_args` is a literal path; the
`@named` aliases only work in the `wordlist` option. Preview with
`pipeline-preview FILE` or `preset-preview NAME` to see the merged options and
the exact argv before a single request is sent.

## Recon and validation example

[`examples/pipelines/recon-validation.yaml`](../examples/pipelines/recon-validation.yaml)
chains explicit discovery, local URL triage and bounded validation:

```bash
bash freebuff.sh preset-save lab-recon-validation examples/pipelines/recon-validation.yaml
bash freebuff.sh preset-preview lab-recon-validation --target lab.example
bash freebuff.sh preset-run lab-recon-validation --target lab.example
```

`url-triage` is a local stage, not an installed tool. It normalises URLs and
can keep one representative per endpoint, parameter signature or host before
`dalfox`/`sqlmap` see them. Set a per-node `max_targets` on validation stages so
a large crawl cannot turn into an unbounded number of active jobs. The stage
never creates a candidate or sends traffic; validation adapters still require
manual `candidate-verify`.

The TUI **U** shortcut runs the selected discovery/crawl/parameter tools as a
parameter-URL pipeline. Validation tools selected alongside them (`dalfox`,
`sqlmap`, `ghauri`, `commix`, `nuclei`, `crlfuzz`) are appended as explicit
final stages with `params_only: true`, `finding_candidate` output, upstream skip
and a ten-target per-stage cap. They are not launched implicitly: select them,
preview with F3, then run.

The web console's **Build a workflow** panel composes the same JSON presets
(templates included) and saves them into this library, so the CLI and TUI can
preview and run them unchanged. The TUI's F6 dialog continues to import existing
JSON/YAML files.

Press **F6** or **Presets** in the TUI to open the library. Select a preset, set
an optional target override, and choose **Preview / lint** or **Run preset**.
Selection alone launches nothing. The dialog also imports/updates files and
removes a selected preset after its removal checkbox is checked. Cancellation
never starts a run. Removing a preset leaves all existing jobs/results intact.

Equivalent typed TUI commands:

```text
preset-list
preset-show NAME
preset-save NAME FILE [replace=true]
preset-preview NAME [TARGET]
preset-lint NAME [TARGET]
preset-run NAME [TARGET]
preset-remove NAME
```

The library allows 256 presets, 100 nodes per pipeline and 1 MB per file. Preset
names use 1–64 letters/digits/underscores/hyphens. The directory and files must be
owned and private; writes use a lock and atomic replacement. Invalid or stale
presets are reported in the selector and remain explicitly removable or
replaceable. Actual tool availability, input scope and option validity are
rechecked by the selected daemon at preview and execution time.
