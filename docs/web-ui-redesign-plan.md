# Warden web UI — structure and redesign plan

**Status:** proposal for review  
**Prototype:** [`ui-prototypes/warden-ui-directions.html`](ui-prototypes/warden-ui-directions.html)  
**Scope:** web console structure and interaction design. No daemon, scope, validation or evidence-policy changes.

## 1. Why the current UI needs a structural change

The console currently uses five horizontal modules: **Overview, Tools, Workflows, Results, Jobs & logs**. Those modules contain roughly twenty separate jobs:

| Module | What is embedded today |
| --- | --- |
| Overview | Six counters, workflow runs |
| Tools | Tool deck, readiness matrix, ad-hoc launch form, structured schema form, saved defaults, custom tool editor/installer |
| Workflows | Four archetype cards, guided tool picker, recipe runner, explicit tool list, pipeline file runner, preset CRUD, workflow builder, stage table, bindings, schedules, BBOT, Trickest, explicit DAG |
| Results | Candidates, paging, export/diff/ingest, screenshots, surface map, technology lookup, coverage, evidence |
| Jobs & logs | Jobs, output viewer, monitors, events, audit log |

The main usability failures are structural, not cosmetic:

1. **Important actions hide inside accordions.** The workflow builder, schedules and integrations are all `<details>` elements below a long Workflows page.
2. **The same page serves unrelated tasks.** Creating a workflow, binding a profile, running a saved preset and launching Trickest should not share one scroll position.
3. **Action feedback is dislocated.** The result preview lives physically inside the Tools module, so a workflow run started from Workflows reports elsewhere.
4. **Tables are not investigation surfaces.** Candidates have kind/parameter filters, but no search, saved views, detail pane, source filters or grouping. Surface and evidence are separate tables on the same page.
5. **Status is scattered.** Scope, readiness, missing tools, stale schedules and manual-review counts are not collected into one place, so small but consequential items are easy to miss.
6. **Navigation is not addressable.** The active module is transient JavaScript state; a page, filter or selected run cannot be bookmarked or linked.
7. **The same visual weight is given to everything.** Readiness blockers, manual review queues, safe observations and verified findings compete for attention.

## 2. Design principles

1. **One page = one operator job.** A page may contain related tables, but it must have one purpose and one primary action.
2. **Persistent engagement context.** Profile, target scope, enforcement state, daemon state and active runs are always visible.
3. **Nothing critical inside a collapsed control.** Scope, readiness, active runs, review queues and missing-tool warnings are first-class page regions.
4. **Master–detail for data.** Endpoints, assets, findings and evidence use a list plus detail pane or full detail page. Small metadata must not be buried in a wide table.
5. **Deep-linkable state.** Route, filters, selected entity and active run live in the URL hash, so screens can be bookmarked and reloaded.
6. **Preview before launch.** Every run action shows target, scope, caps, missing stages and expected traffic before execution.
7. **Candidate is not verified.** The vocabulary and visual treatment stay explicit: `Observation` → `Review prompt` → `Candidate` → `Verified finding`.
8. **Global activity, local feedback.** A persistent activity drawer records actions and results; inline banners confirm the action on the page where it happened.
9. **Dense, but scannable.** Use compact tables and panels, but separate sections with whitespace and hierarchy instead of putting multiple unrelated card grids in one panel.
10. **No backend fork.** The UI continues to use the existing token-authenticated `/api/*` contract and daemon-enforced scope/readiness.

## 3. Proposed information architecture

```
Engagement context (always visible)
├── Mission control          #/engagements/:id/mission
├── Scope & readiness        #/engagements/:id/scope
├── Activity                 #/engagements/:id/activity
│
├── Recon
│   ├── Assets & services    #/engagements/:id/assets
│   ├── Technologies         #/engagements/:id/technologies
│   ├── DNS & certificates   #/engagements/:id/dns
│   └── Screenshots          #/engagements/:id/screenshots
│
├── Surface
│   ├── Endpoints            #/engagements/:id/surface/endpoints
│   ├── Parameters           #/engagements/:id/surface/parameters
│   ├── JavaScript           #/engagements/:id/surface/javascript
│   └── Content discovery    #/engagements/:id/surface/content
│
├── Workflows
│   ├── Library              #/engagements/:id/workflows
│   ├── Builder              #/engagements/:id/workflows/builder/:preset
│   ├── Runs                 #/engagements/:id/runs
│   ├── Run detail           #/engagements/:id/runs/:run
│   ├── Schedules            #/engagements/:id/workflows/schedules
│   └── Integrations         #/engagements/:id/workflows/integrations
│
├── Review
│   ├── Review queue         #/engagements/:id/review
│   ├── Validators           #/engagements/:id/validators
│   └── Findings & evidence  #/engagements/:id/findings
│
├── Output
│   ├── Reports              #/engagements/:id/reports
│   └── Coverage             #/engagements/:id/coverage
│
└── System
    ├── Tools & readiness    #/engagements/:id/tools
    └── Settings             #/engagements/:id/settings
```

Query parameters carry table state, for example:

```
#/engagements/acme-lab/surface/endpoints?params=1&source=katana&changed=24h
#/engagements/acme-lab/review?bucket=idor&state=unreviewed
#/engagements/acme-lab/runs/42?stage=linkfinder
```

### Current section → new home

| Current location | New home |
| --- | --- |
| Header profile/new/start/delete | Persistent engagement switcher; lifecycle actions in **Scope & readiness** |
| Overview counters and runs | **Mission control**; run history in **Workflows → Runs** |
| Tool deck and readiness | **Tools & readiness** catalog |
| Ad-hoc launch form and schema form | **Tools → Run a tool** drawer, with the same validation as today |
| Custom tool editor | **Tools & readiness → Custom tools** |
| Workflow archetypes and recipes | **Workflows → Library** |
| Guided picker | Part of **Workflows → Library** as “Start from capabilities” |
| Workflow builder and stage table | Dedicated **Workflow builder** page |
| Presets and bindings | Preset list in **Library**; binding controls in Builder and Scope |
| Schedules | **Workflows → Schedules** |
| BBOT, Trickest and DAG | **Workflows → Integrations** |
| Candidates and paging | **Surface → Endpoints/Parameters**, plus **Review queue** |
| Gallery | **Recon → Screenshots** |
| Surface map and technology | **Recon → Assets/Technologies** |
| Coverage and evidence | **Output → Coverage** and **Review → Findings & evidence** |
| Save/export/ingest/diff | **Output → Reports** |
| Jobs and output | **Workflows → Runs** and **Run detail** |
| Monitors | **Workflows → Schedules** |
| Events and audit | **Activity** |
| Global action result | Persistent **Activity drawer**, plus inline page feedback |

## 4. Three structural directions

The prototype shows one representative screen for each direction. All three use the same design tokens, but they organize the product differently.

### Direction A — Command center

```
┌──────────────────────────────────────────────────────────────┐
│ Context bar: engagement · scope · daemon · active run        │
├───────────────┬──────────────────────────────────────────────┤
│ Persistent    │ Page header + primary action                 │
│ left rail     │ Attention strip                              │
│               │ KPI row                                      │
│ Command       │ Active run          │ Needs your attention    │
│ Engagement    │ Recent observations                           │
│ Surface       │ Coverage / schedule                           │
│ Testing       │                                              │
│ Output        │                                              │
│ System        │                                              │
└───────────────┴──────────────────────────────────────────────┘
```

**Strengths:** strongest whole-engagement orientation; clear top-level map; status and blockers have a permanent home; easy to add pages without overloading tabs.  
**Tradeoff:** more pages and navigation than a single dashboard; requires disciplined page ownership.

### Direction B — Split workbench

```
┌ Context bar ─────────────────────────────────────────────────┐
├──────┬──────────────┬──────────────────────┬─────────────────┤
│ Icon │ Entity list  │ Detail               │ Inspector       │
│ rail │ search       │ tabs + data          │ scope/provenance│
│      │ filters      │ actions              │ related/activity│
│      │ rows         │                      │                 │
└──────┴──────────────┴──────────────────────┴─────────────────┘
```

**Strengths:** best for endpoint, parameter, asset, evidence and finding triage; small metadata stays visible in the inspector; rapid list-to-detail movement.  
**Tradeoff:** cramped at smaller widths; not ideal for dashboard or workflow-building tasks; needs careful keyboard and empty-state design.

### Direction C — Phase board

```
┌ Top navigation ──────────────────────────────────────────────┐
│ Run header: workflow · target · controls                     │
│ Scope → Discover → Map → Enumerate → Validate → Report       │
├───────────────────────────────────────┬──────────────────────┤
│ Stage board                           │ Run summary          │
│ JavaScript intelligence               │ progress / caps      │
│ Content & parameters                  │ safety gates         │
│ Validation handoff                    │ activity             │
└───────────────────────────────────────┴──────────────────────┘
```

**Strengths:** makes the Haddix/TBHM methodology legible; every stage and blocker is visible; ideal for running and supervising a workflow.  
**Tradeoff:** weak as the only shell for all data; long stage lists need grouping and filters; cross-run comparison needs a separate Runs page.

## 5. Recommendation

Use **A as the application shell**, adopt **B's master–detail pattern** for Surface, Review and Findings, and use **C as the full-page Workflow Run detail**.

This hybrid gives one stable navigation model without forcing every task into the same layout:

- A owns the left rail, context bar, Mission control, Scope, Tools, Reports and Activity.
- B is reused as a page-level component, not another global shell.
- C appears when the operator opens a specific run; the builder remains a separate focused page.

The production visual language should remain dark and operator-focused, but switch from all-monospace to a readable sans-serif UI face with monospace reserved for targets, URLs, parameters, argv, hashes and raw output.

## 6. Page specifications

### Mission control
- Attention strip: missing tools, review backlog, stale schedules, unverified findings.
- KPI row: assets, endpoints, parameters, candidates, verified findings, active runs.
- Active run card with phase progress and current stage.
- Recent observations with type/source/scope filters.
- Coverage summary and next scheduled run.
- No editing forms on this page.

### Scope & readiness
- Engagement name, client, authorization reference and date window.
- Scope rules with enforcement state and parsed counts.
- Daemon/profile state and parallel limits.
- Readiness summary grouped by phase, with exact missing binary/wordlist reasons.
- Tool install/check actions remain explicit.
- Workspace lifecycle controls live here, not in the global header.

### Surface explorer
- Master–detail layout from Direction B.
- Tabs: Endpoints, Parameters, JavaScript, Content.
- Filters: host, source, status, parameter count, changed-since, scope state.
- Detail: URL, method/status, parameters, candidate signals, requests, provenance, related entities, notes.
- Candidate signals are “review prompts,” never styled as verified findings.

### Review queue
- One queue per manual bucket: IDOR, SSRF, redirect, generic, traversal, XXE, NoSQL.
- Table columns: bucket, target, signal, source, age, state, proof.
- Detail drawer with request/response evidence, Burp handoff and verification proof form.
- Bulk actions are limited to triage state, never automatic verification.

### Workflow library
- Card catalogue of archetypes, recipes and saved presets.
- Each card shows target type, stage count, mode, readiness and last run.
- “Start from capabilities” guided picker is a secondary path, not mixed with the builder.
- No builder form on the library page.

### Workflow builder
- Dedicated page with name, target, caps, mode and stage graph.
- Stage table and add-stage form in separate regions.
- Visual phase grouping with a stage graph preview.
- “Validate / preview” is the primary action; “Save and run” is a separate, reviewed action.
- Readiness errors link directly to the relevant tool.

### Run detail
- Direction C.
- Phase stepper, stage board, run controls, caps, safety gates, activity and stage output.
- Manual-review stages remain visible as queues, not silent steps.
- Logs are paginated in a drawer or lower panel.

### Tools & readiness
- Catalogue, readiness matrix, custom tools and saved defaults.
- Launch drawer is opened from a selected tool; it never occupies the catalog page.
- Warnings distinguish `not installed`, `needs options`, `not approved for engagement` and `ready`.

### Reports, coverage and activity
- Reports: snapshot, export, ingest, diff and format choice.
- Coverage: per-category status and evidence.
- Activity: actions, events, monitors and audit, with filters and a persistent mini-drawer everywhere else.

## 7. Component and interaction rules

- **Context bar:** engagement switcher, scope badge, daemon state, run count, global search (`Ctrl/Cmd+K`).
- **Page header:** breadcrumb, title, one-sentence purpose, primary action, overflow menu.
- **Attention items:** icon, short cause, count, single CTA, severity color.
- **Master–detail:** list remembers scroll and selection; detail deep-links; inspector collapses below 1280 px.
- **Tables:** search, filter chips, column visibility, sticky header, row count, empty state with a next action.
- **Drawers:** global Activity and per-entity detail; `Esc` closes; focus is trapped and restored.
- **Status vocabulary:** `ready`, `missing`, `blocked`, `queued`, `running`, `done`, `stale`, `unreviewed`, `candidate`, `verified`.
- **Scope language:** “in scope,” “out of scope,” “manual approval required,” never a bare green checkmark.
- **Empty states:** say what ran, what was expected and the next safe action.
- **Errors:** show the failing stage/tool and preserve the inputs; never replace the whole page with a toast.

## 8. Technical shape

The daemon currently serves exactly `/` and `/console.js`; there are no external web assets. The redesign should preserve that security property.

- Keep a token-authenticated single-page console with hash-based routing.
- Keep CSS inline or add a separately allow-listed stylesheet only if needed.
- If JavaScript is split into modules, update `web.py`, the route allowlist and web asset tests together. Do not fetch third-party assets or CDNs.
- Reuse existing `/api/*` reads and `/api/action` mutations. No new authorization boundary.
- Keep scope, readiness, argv and verification enforcement in the daemon. The UI only explains and previews decisions.
- Add a small in-memory route/view model; do not introduce a client framework unless a later phase proves the complexity requires it.
- Every page route must load correctly on refresh and with a direct hash URL.
- Preserve token rotation behavior, stale-response cancellation, workspace switching and output paging.

## 9. Delivery sequence

### Phase 0 — Structure sign-off
- Review A/B/C prototype.
- Choose the shell and confirm the hybrid recommendation or an alternative.
- Freeze the page map and naming.

### Phase 1 — Shell and routing
- Add design tokens, context bar, left rail, breadcrumbs and hash router.
- Move Overview counters, runs and activity into Mission control and Activity.
- Add the persistent Activity drawer and inline action feedback.
- No data behavior changes.

### Phase 2 — Surface and review
- Move candidates, surface, screenshots, coverage and evidence out of the single Results page.
- Build the Surface master–detail layout.
- Add the manual Review queue with bucket filters.
- Keep export/SARIF behavior unchanged.

### Phase 3 — Workflows
- Split Library, Builder, Runs, Run detail, Schedules and Integrations.
- Reuse the existing archetype, preset, binding and schedule actions.
- Add the phase-board run view and stage-level output.
- Keep preview/run validation and readiness gates intact.

### Phase 4 — Tools and reports
- Move the tool deck, launch form and custom tools into their own pages/drawers.
- Split reports, exports, ingest and diff from coverage.
- Add readiness deep-links from blocked stages.

### Phase 5 — Hardening
- Keyboard navigation and command palette.
- Responsive behavior and inspector collapse.
- Empty/error/loading states.
- Focus management, contrast and reduced motion.
- Regression tests for routing, token handling, workspace switching, run actions and exports.

## 10. Acceptance criteria

- No primary capability is reachable only through a collapsed `<details>` element.
- Scope, readiness blockers, review backlog and active runs are visible from Mission control.
- A page refresh restores the active page, filters and selected run/entity.
- Surface and Review use a list + detail pattern; every row exposes source, scope and evidence.
- Workflow Library, Builder, Run detail, Schedules and Integrations are separate destinations.
- Starting a run from any page produces feedback on that page and in the Activity drawer.
- The UI never presents a candidate as verified and never implies automatic exploitation.
- Existing token, scope, rate, readiness and manual-verification controls still pass their tests.
- The console remains loopback-only and uses no external assets.

## 11. Review questions

1. Which shell should own the product: **A**, **B**, **C**, or the recommended **A + B detail + C run** hybrid?
2. Is the left-rail grouping (`Command / Recon / Surface / Workflows / Review / Output / System`) the right vocabulary?
3. Should **Review queue** be a top-level destination or a child of **Findings**?
4. Should **Tools & readiness** remain a top-level page or move under **System** only?
5. Is the Mission-control alert strip the right place for missing-tool and stale-schedule warnings?

Once the shell is chosen, Phase 1 can be implemented against the existing APIs without changing scan behavior.
