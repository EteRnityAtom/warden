import re
from html.parser import HTMLParser
from importlib.resources import files


def test_guided_run_validates_stage_tool_requirement_before_posting():
    script = files('warden').joinpath('data/web-console.js').read_text()
    note = script.split('function updateGuidedNote()', 1)[1].split('\n}', 1)[0]
    targets = script.split('function updateGuidedNoteFromTargets()', 1)[1].split('\n}', 1)[0]
    stage = script.split('const GUIDED_STAGE_TOOLS', 1)[1].split(';', 1)[0]
    for tool in ('katana', 'deep-crawler', 'gau', 'waybackurls', 'waymore', 'urlfinder',
                 'gospider', 'hakrawler', 'ffuf', 'arjun', 'x8', 'whatweb'):
        assert "'" + tool + "'" in stage, tool
    assert "'httpx'" not in stage
    assert 'GUIDED_STAGE_TOOLS' in targets
    assert 'httpx alone' in targets
    assert 'GUIDED_STAGE_TOOLS' in note
    assert 'httpx alone' in note


def test_workspace_reset_restores_checkbox_defaults_and_writes_input_values():
    html = files('warden').joinpath('data/web-console.html').read_text()
    script = files('warden').joinpath('data/web-console.js').read_text()
    reset = script.split('function clearWorkspaceState()', 1)[1].split('\n}', 1)[0]
    assert "if (item.type === 'checkbox') item.checked = Boolean(item.defaultChecked);" in reset
    for control in ('d-format-in', 'bbot-rate', 'new-parallel', 'new-host-parallel',
                    'new-rate-cap', 'new-host-rate-cap', 'new-max-candidates',
                    'new-max-output-lines'):
        assert "setValue('" + control + "'" in reset, control
        assert "setText('" + control + "'" not in reset, control
    for control in ('bbot-skip-keyless', 'new-setup', 'new-switch',
                    'target-rotate', 'target-setup', 'target-switch'):
        assert 'id="' + control + '" type="checkbox" checked' in html, control
    for tool in ('sqlmap', 'ghauri', 'sstimap', 'commix', 'dalfox'):
        assert html.count('name="exploit-tool" value="' + tool + '" checked') == 1, tool
    assert 'input.checked = input.defaultChecked;' in script


def test_javascript_page_loads_secret_findings_and_refreshes_them():
    script = files('warden').joinpath('data/web-console.js').read_text()
    findings = script.split('const loadFindings =', 1)[1].split(';', 1)[0]
    assert "'javascript'" in findings
    assert "const loadScripts = page === 'javascript';" in script


def test_phase_rail_and_stage_cards_count_partial_and_empty_as_terminal():
    script = files('warden').joinpath('data/web-console.js').read_text()
    done = script.split('function isDoneStage', 1)[1].split('}', 1)[0]
    failed = script.split('function isFailedStage', 1)[1].split('}', 1)[0]
    assert "'empty'" in done
    assert "'partial'" in failed
    stats = script.split('function phaseStats(stages)', 1)[1].split('function phaseClass', 1)[0]
    assert 'isDoneStage(verdict)' in stats and 'isFailedStage(verdict)' in stats
    card = script.split('function stageCard(stage)', 1)[1].split('function renderRunNotices', 1)[0]
    assert 'isDoneStage(stage.state)' in card and 'isFailedStage(stage.state)' in card


def test_tool_dialog_waits_for_an_exact_known_tool_before_loading_schema():
    script = files('warden').joinpath('data/web-console.js').read_text()
    assert 'function schemaToolNames()' in script
    load = script.split('async function loadSchema(', 1)[1].split('function readTypedOptions', 1)[0]
    assert 'if (tool && !schemaToolNames().has(tool))' in load
    assert 'loadSchema({ quiet: true })' in script


def test_run_job_never_falls_back_to_an_unrelated_job_with_the_same_target():
    script = files('warden').joinpath('data/web-console.js').read_text()
    body = script.split('function runJob(run)', 1)[1].split('\n}', 1)[0]
    assert 'job.target === run.target' not in body
    assert '|| null' in body


def test_quarantined_jobs_offer_the_fix_action():
    script = files('warden').joinpath('data/web-console.js').read_text()
    jobs = script.split('function renderJobs()', 1)[1].split('function renderSchedules()', 1)[0]
    assert "['failed', 'quarantined'].includes(job.state)" in jobs
    assert "perform(null, 'fix', { job: job.id })" in jobs


def test_builder_and_stage_editor_offer_the_same_transform_options():
    html = files('warden').joinpath('data/web-console.html').read_text()

    def transforms(select_id):
        block = html.split('id="' + select_id + '"', 1)[1].split('</select>', 1)[0]
        options = re.findall(r'<option(?: value="([^"]*)")?>([^<]*)</option>', block)
        return [value or label for value, label in options]

    assert transforms('wf-transform') == transforms('wf-edit-transform')


class ConsoleMarkup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids, self.scripts, self.event_handlers, self.meta = [], [], [], []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if 'id' in attrs:
            self.ids.append(attrs['id'])
        if tag == 'script':
            self.scripts.append(attrs.get('src'))
        self.event_handlers.extend(key for key in attrs if key.startswith('on'))
        if tag == 'meta':
            self.meta.append(attrs)


def test_console_loads_candidates_on_every_page_that_renders_them():
    script = files('warden').joinpath('data/web-console.js').read_text()
    # Pages that read state.candidates / state.findings directly (screenshots,
    # endpoints, review, validators, findings, mission) must be in the refresh
    # list, or they render stale or empty candidate data between polls.
    listing = script.split('const needsCandidates =', 1)[1].split(';', 1)[0]
    for page in ('mission', 'screenshots', 'endpoints', 'parameters', 'javascript',
                 'content', 'review', 'validators', 'findings'):
        assert "'" + page + "'" in listing, page


def test_workspace_switch_clears_every_counter_the_nav_badges_read():
    script = files('warden').joinpath('data/web-console.js').read_text()
    reset = script.split('function clearWorkspaceState()', 1)[1].split('\n}', 1)[0]
    # Each nav badge is computed from one of these fields, so one left behind
    # shows the previous workspace's count until some later refresh lands.
    for field in ('state.surface = null', 'state.readiness = []', 'state.jobs = []',
                  'state.runs = []', 'state.osint = null', 'state.rotator = null',
                  'state.review = {', 'state.candidatesLoaded = false'):
        assert field in reset, field
    # The cleared values have to reach the DOM immediately: when the target
    # daemon is stopped the refresh that would repaint them never completes.
    assert 'renderShell()' in reset and 'renderPage()' in reset


def test_console_controls_match_packaged_script_without_inline_execution():
    html = files('warden').joinpath('data/web-console.html').read_text()
    script = files('warden').joinpath('data/web-console.js').read_text()
    reset = script.split('function clearWorkspaceState()', 1)[1].split('\n}', 1)[0]
    markup = ConsoleMarkup()
    markup.feed(html)
    assert len(markup.ids) == len(set(markup.ids)), 'duplicate element IDs break isolated view updates'
    assert markup.scripts == ['/console.js'] and not markup.event_handlers
    references = set(re.findall(r"\$\('([^']+)'\)", script))
    references.update(re.findall(r"bind\('([^']+)'\s*,", script))
    missing = references - set(markup.ids)
    assert not missing, f'script references missing controls: {missing}'
    assert any(row.get('name') == 'warden-session-token' and row.get('content') == '__WARDEN_SESSION_TOKEN__' for row in markup.meta)
    assert 'localStorage' not in script and 'sessionStorage' not in script
    assert '.innerHTML' not in script and 'eval(' not in script
    for control in ('ws-select', 'ws-new', 'ws-delete', 'tool-form', 'preset-select', 'coverage-rows', 'evidence-rows', 'action-result'):
        assert control in markup.ids
    assert 'guided-groups' in markup.ids and 'guided-run' in markup.ids
    assert 'surface-rows' in markup.ids and 'surface-endpoints' in markup.ids
    assert 'domain-rows' in markup.ids and 'subdomain-rows' in markup.ids
    assert 'domain-tech' in markup.ids and 'subdomain-tech' in markup.ids
    assert 'domain-summary' in markup.ids and 'subdomain-summary' in markup.ids
    assert 'data-page-panel="domains"' in html and 'data-page-panel="subdomains"' in html
    assert 'domain-tech-options' in markup.ids and 'subdomain-tech-options' in markup.ids
    assert 'pipeline-msg' in markup.ids and 'pipelinePath' in script and 'setPipelineNotice' in script
    assert 'favicon.svg' in html
    assert 'syncClearButtons' in script and 'domain-clear' in script and 'subdomain-clear' in script
    assert 'tech-rows' in markup.ids and 'tech-note' in markup.ids
    assert 'groupTechnologies' in script and 'lookupGroupCell' in script
    assert 'sizeLabel' in script and 'function activeEndpoint(endpoint)' in script
    assert 'status >= 200 && status <= 500' in script
    assert "host + '|size:'" not in script
    assert 'Same-size endpoints stay listed' in script
    assert 'Never substitute another host' in script
    assert 'const statusOrder = Number(left.status) - Number(right.status);' in script
    assert "setValue('wf-interval', '86400')" in reset, \
        'the builder schedule interval default must survive a workspace-state reset'
    for control in ('target-parallel', 'target-host-parallel', 'target-rate-cap',
                    'target-host-rate-cap', 'target-max-candidates', 'target-max-output-lines'):
        assert "setValue('" + control + "', '" in reset, control
    assert 'optional baseline' not in html, 'diff path is the baseline; --against is the newer snapshot'
    assert 'Against snapshot (optional newer state)' in html
    for control in ('archetype-cards', 'archetype-note', 'wf-mode', 'wf-interval',
                    'wf-bind', 'wf-bound-load', 'wf-unbind', 'wf-binding-note',
                    'wf-schedule', 'wf-schedules-rows', 'wf-schedule-note', 'wf-msg'):
        assert control in markup.ids
    assert 'Grey placeholder text is not data' in html
    assert re.search(r'<input id="new-enforce" type="checkbox" checked>', html), \
        'new workspaces must enforce their scope filter by default'
    for control in ('new-rate-cap', 'new-host-rate-cap', 'new-max-candidates',
                    'new-max-output-lines'):
        assert control in markup.ids, control
    assert "max_output_lines: number('new-max-output-lines')" in script
    assert "bind('ws-new', openWorkspaceDialog)" in script
    assert "$('new-enforce').checked = true" in script, \
        'reopening the workspace dialog must reset the safe enforcement default'
    for control in ('settings-profile-name', 'settings-profile-file', 'settings-profile-add',
                    'settings-profile-remove', 'settings-key-name', 'settings-key-value',
                    'settings-key-add', 'settings-key-remove', 'settings-notify-config',
                    'settings-notify-provider', 'settings-notify-approved',
                    'settings-notify-enable', 'settings-notify-disable',
                    'coverage-mark-target', 'coverage-mark-number', 'coverage-mark-status',
                    'coverage-mark-note', 'coverage-mark'):
        assert control in markup.ids
    for action in ('profile-add', 'profile-remove', 'key-set', 'key-remove',
                   'notify-enable', 'notify-disable', 'coverage-mark'):
        assert "'" + action + "'" in script
    assert "$('coverage-mark-number').value = '1'" in script, \
        'the coverage category default must survive a workspace-state reset'
    assert '/api/workflow-archetypes' in script and 'workflow-bind' in script
    assert 'pipeline-schedule' in script and 'workflow-unbind' in script
    assert script.count("diff.changed ? ' / ~' + diff.changed") >= 2, 'monitor and schedule views must show changed counts'
    assert 'same-URL body-hash, ASN or WAF changes' in script
    assert "state.page === 'mission' ? state.runs[state.runs.length - 1]" in script, \
        'mission must load progress for the latest completed run, not only active runs'
    assert 'data-module-panel="workflows"' in html
    assert 'data-module-panel="results"' in html
    assert 'deep-crawler' in script and 'sstimap' in script and 'whatweb' in script
    assert 'nvd.nist.gov' in script and 'exploit-db.com' in script
    assert 'gallery' in markup.ids and 'gallery-note' in markup.ids
    assert 'Visual triage' in html and 'renderGallery' in script
    assert '/api/screenshot?path=' in script
    assert 'renderDomains' in script and 'renderSubdomains' in script
    assert 'domains_total' in script and 'subdomains_total' in script
    assert 'data-page-panel="osint"' in html and 'data-page-panel="rotator"' in html
    assert 'renderOsint' in script and 'renderRotator' in script
    assert 'osint-scan' in script and 'iprotator-start' in script and 'rotate_ip' in script
    assert 'startRotator' in script and "state === 'failed'" in script
    assert 'mubeng' in html and 'mubeng' in script and 'rotator-gateway' in html
    for control in ('osint-records', 'osint-search', 'osint-kind', 'osint-start', 'osint-stop',
                    'osint-scan', 'osint-reset', 'osint-status', 'osint-hosts',
                    'rotator-toggle', 'rotator-state', 'rotator-start', 'rotator-stop',
                    'rotator-refresh', 'rotator-sources', 'rotator-pool', 'a-rotate',
                    'rotator-gateway', 'rotator-gateway-state', 'rotator-gateway-note'):
        assert control in markup.ids
    assert 'js-secret-rows' in markup.ids and 'js-secret-note' in markup.ids
    assert 'secretRows' in script and 'findingColumns(row, candidate)' in script
    assert "record.rule || record.rule_id" in script and 'evidence.rule' in script
    assert 'const redacted = raw.trim().match' in script and "{ name: redacted[1] }" in script
    assert '...(state.findings || [])' in script and 'const searchable = new Map()' in script
    assert "if (page === 'run-detail' && !runId) page = 'runs'" in script
    assert "go('review?bucket=' + buckets[0])" in script and "#/review?bucket=" in script
    assert 'technologyMatches' in script and 'openSubdomains' in script
    assert "if(job.report)button(tr,'Output'" in script, 'native jobs must not offer an unavailable captured report'
    assert 'run-detail-resume' in markup.ids
    assert "'/api/resume-plan?run=' + encodeURIComponent(id) + '&fresh_budget=1&retry_failed=1'" in script
    assert 'get(resumePlanUrl(id))' in script
    assert 'renderResumePlan(run, plan)' in script
    assert 'Auto-resume off · explicit confirmation required' in script
    assert 'Fresh budget ' in script and 'fits_budget' in script
    assert 'critical_path_seconds' in script and 'estimate_samples' in script
    assert "'resume-run', { run: plan.run_id || run?.id, fresh_budget: true }" in script
    assert 'wf-max-jobs' not in markup.ids and 'wf-max-jobs' not in script
    assert 'resume-max-jobs' not in script and 'Max jobs' not in script
    assert 'job budget applies' not in script and 'stops at the same cap' not in script
    assert 'Checkpoint-only run' in script and 'Checkpointing was not enabled for this run' in script
    assert "selectedLive ? get('/api/run-progress" in script
    assert "liveRun\n      ? get('/api/run-progress" in script
    assert 'checkpoint-runs-panel' in markup.ids and 'checkpoint-runs' in markup.ids
    assert "get('/api/checkpoint-runs?limit=100')" in script
    assert 'renderCheckpointRuns' in script and 'loadCheckpointRuns' in script
    assert 'status not recorded' in script
    assert 'Durable checkpoint runs' in html and 'This never resumes or launches work.' in html
    # Built-in tools keep no captured report, so the control is hidden rather
    # than left permanently disabled. `.btn` sets display, which outranks the
    # user-agent `[hidden]` rule, so the stylesheet must hide it explicitly.
    assert "$('run-detail-log').hidden = !Boolean(run && runJob(run)?.report)" in script
    assert '.btn[hidden]{display:none}' in html
    assert 'No options selected; nothing to save as default.' in script
    assert 'Prefix flags (native tool syntax)' in html
    assert 'DIRECTORY_BRUTEFORCE_TOOLS' in script and 'tool-wordlist-save' in script
    assert 'function needsToolOptions(tool)' in script
    assert "(tool.required_options || []).length" in script
    assert 'if (needsToolOptions(tool)) {' in script
    assert 'function readinessLabel(tool)' in script
    assert 'Enter the wordlist file path for ' in script
    assert 'prefix-managed' in markup.ids and 'pinned_prefix_flags' in script
    assert 'Warden-managed flags (not editable): ' in script
    assert 'already exists. Replace it with this builder graph?' in script
    assert "if (page === 'database') await loadDatabase()" in script
    assert 'warden-key-names' in markup.ids and 'list="warden-key-names"' in html
    assert 'Prowler, ScoutSuite or Pacu JSON' in html
    assert 'Owned by you, mode 0600.' in html
    assert 'job.output_capped' in script and 'output truncated' in script
    assert 'capped.reason' in script and "tag('output truncated', 'amber')" in script
    assert 'pipeline-preview-cards' in markup.ids
    assert 'renderPipelinePreview' in script and 'skip_reason' in script
    assert "tag('skipped', 'amber')" in script and 'preview-card' in html


def test_endpoint_exploitation_dialog_is_wired_to_parameterized_urls():
    html = files('warden').joinpath('data/web-console.html').read_text()
    script = files('warden').joinpath('data/web-console.js').read_text()
    markup = ConsoleMarkup()
    markup.feed(html)
    assert len(markup.ids) == len(set(markup.ids))
    for control in ('exploit-dialog', 'exploit-url', 'exploit-tools', 'exploit-note',
                    'exploit-run', 'exploit-cancel', 'exploit-close'):
        assert control in markup.ids, control
    for tool in ('sqlmap', 'ghauri', 'sstimap', 'commix', 'dalfox', 'crlfuzz',
                 'kxss', 'xss-chrome', 'nuclei'):
        assert f'name="exploit-tool" value="{tool}"' in html, tool
    assert "action('Send to exploitation'" in script
    assert "action('Exploit'" in script
    assert "actions.className = 'actions'" in script
    assert 'function exploitTarget(url)' in script
    assert 'function openExploitDialog(url)' in script
    assert 'async function runExploitDialog()' in script
    assert "bind('exploit-run', runExploitDialog)" in script
    assert "'exploit-url'" in script
    assert "query parameter before sending it to exploitation" in script
    assert "#exploit-tools input[name=\"exploit-tool\"]:checked" in script
    assert 'finite per-stage timeouts and caps' in html


def test_settings_key_datalist_matches_the_session_key_allowlist():
    """The datalist is static markup, so a new allowed key must update it too."""
    from warden.secrets import ALLOWED_KEYS

    html = files('warden').joinpath('data/web-console.html').read_text()
    block = html.split('id="warden-key-names"', 1)[1].split('</datalist>', 1)[0]
    offered = set(re.findall(r'<option value="([A-Z0-9_]+)"', block))
    assert offered == set(ALLOWED_KEYS), offered ^ set(ALLOWED_KEYS)
