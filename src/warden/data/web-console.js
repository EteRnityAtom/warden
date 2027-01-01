'use strict';

const $ = id => document.getElementById(id);
const text = value => value === null || value === undefined ? '' : String(value);
const SVG_NS = 'http://www.w3.org/2000/svg';
let TOKEN = new URLSearchParams(location.search).get('token') || document.querySelector('meta[name="warden-session-token"]')?.content || '';
if (TOKEN) history.replaceState(null, '', location.pathname + location.hash);

const PAGE_TITLES = {
  mission: 'Mission control', scope: 'Scope & readiness', activity: 'Activity', assets: 'Assets & services',
  'open-ports': 'Open ports', domains: 'Domains', subdomains: 'Subdomains', osint: 'OSINT crawler', tracking: 'Tracking IDs',
  technologies: 'Technologies', screenshots: 'Screenshots', endpoints: 'Endpoints & parameters',
  parameters: 'Parameters', javascript: 'JavaScript & secrets', content: 'Content discovery',
  workflows: 'Workflow library', builder: 'Workflow builder', runs: 'Workflow runs', 'run-detail': 'Run detail',
  jobs: 'Jobs & output', schedules: 'Schedules & monitors', integrations: 'Integrations', review: 'Review queue',
  validators: 'Validators', findings: 'Findings & evidence', reports: 'Reports & exports',
  coverage: 'Coverage', tools: 'Tools & readiness', rotator: 'IP rotator', database: 'Database', settings: 'Settings'
};
const PAGE_INDEX = [
  ['mission', 'Command center', 'Status, current run, attention and recent observations'],
  ['scope', 'Scope & readiness', 'Authorization context, scope rules and execution limits'],
  ['activity', 'Activity', 'Daemon events, action receipts and audit trail'],
  ['assets', 'Assets & services', 'Observed hosts, services, endpoints and relationships'],
  ['open-ports', 'Open ports', 'Naabu open TCP port observations by host'],
  ['domains', 'Domains', 'Registrable domains with separate child subdomains and technology rollup'],
  ['subdomains', 'Subdomains', 'Strict child hosts grouped under their parent domain'],
  ['osint', 'OSINT crawler', 'Emails, phones, addresses, socials, documents and buckets'],
  ['tracking', 'Tracking IDs', 'Hosts that share an analytics, tag-manager or pixel ID'],
  ['technologies', 'Technologies', 'Fingerprints and version-aware lookup hints'],
  ['screenshots', 'Screenshots', 'Visual triage of captured pages'],
  ['endpoints', 'Endpoints', 'Split workbench with parameters, provenance and evidence'],
  ['parameters', 'Parameters', 'Observed names, buckets and review playbooks'],
  ['javascript', 'JavaScript & secrets', 'Script and secret observations for manual review'],
  ['content', 'Content discovery', 'Directory and file observations'],
  ['review', 'Review queue', 'Manual parameter-bucket prompts'],
  ['workflows', 'Workflows', 'Archetypes, guided runs and saved presets'],
  ['builder', 'Workflow builder', 'Explicit stages, dependencies and caps'],
  ['runs', 'Runs', 'Workflow history and stage progress'],
  ['jobs', 'Jobs', 'Tool output, stop and fix'],
  ['schedules', 'Schedules & monitors', 'Recurring workflow and tool execution'],
  ['integrations', 'Integrations', 'BBOT, Trickest and DAG handoffs'],
  ['validators', 'Validators', 'Manual validation queue and proof capture'],
  ['findings', 'Findings & evidence', 'Verified candidates and HTTP evidence'],
  ['reports', 'Reports & exports', 'Snapshots, exports, imports and diffs'],
  ['coverage', 'Coverage', 'Observed test areas and status'],
  ['tools', 'Tools & readiness', 'Exact blockers before launch'],
  ['rotator', 'IP rotator', 'GitHub proxy harvest, live checks and round-robin egress'],
  ['database', 'Database', 'Candidate log, archive and dead inventory retention'],
  ['settings', 'Settings', 'Daemon capabilities and limits']
];
const GUIDED_GROUPS = [
  { label: 'Host discovery', tools: ['subfinder'] },
  { label: 'Live HTTP probe & technology', tools: ['httpx'] },
  { label: 'URL history / passive discovery', tools: ['gau', 'waybackurls', 'waymore', 'urlfinder'] },
  { label: 'Directory brute force (FFUF only)', tools: ['ffuf'] },
  { label: 'Crawl and JavaScript recon', tools: ['katana', 'deep-crawler', 'gospider', 'hakrawler'] },
  { label: 'Page technology fingerprint', tools: ['whatweb'] },
  { label: 'Parameter discovery', tools: ['arjun', 'x8'] },
  { label: 'Validation — parameter URLs, or any page for XSS', tools: ['xss-chrome', 'dalfox', 'sqlmap', 'ghauri', 'commix', 'sstimap'] }
];
const GUIDED_DEFAULTS = new Set(['subfinder', 'httpx', 'gau', 'waybackurls', 'waymore', 'urlfinder',
  'katana', 'deep-crawler', 'gospider', 'hakrawler', 'whatweb', 'ffuf', 'arjun']);
// Must match url_params() in pipelines.py: at least one crawler, technology or
// parameter tool is required to feed url-params. httpx alone only probes.
const GUIDED_STAGE_TOOLS = new Set(['katana', 'deep-crawler', 'gau', 'waybackurls', 'waymore',
  'urlfinder', 'gospider', 'hakrawler', 'ffuf', 'arjun', 'x8', 'whatweb']);
const MANUAL_BUCKETS = ['idor', 'traversal', 'xxe', 'nosql', 'ssrf', 'redirect', 'generic'];
const BUCKET_FALLBACK = {
  idor: 'IDOR / object access', traversal: 'Path traversal', xxe: 'XXE', nosql: 'NoSQL injection',
  ssrf: 'SSRF', redirect: 'Open redirect', generic: 'Generic parameters'
};
const VALIDATOR_TOOLS = ['xss-chrome', 'dalfox', 'sqlmap', 'ghauri', 'commix', 'sstimap', 'crlfuzz'];
const TRIAGE_STATES = ['new', 'triaged', 'retest', 'accepted', 'rejected', 'duplicate'];
const RECEIPT_ACTIONS = new Set(['prepare', 'pipeline-preview', 'preset-preview', 'export', 'save', 'diff', 'ingest']);
const CONTENT_TOOLS = ['dirsearch', 'ffuf', 'gobuster', 'feroxbuster', 'ferox', 'kiterunner'];
const JS_TOOLS = ['subjs', 'linkfinder', 'secretfinder', 'js-analyze'];
const DIRECTORY_BRUTEFORCE_TOOLS = new Set(['ffuf', 'feroxbuster', 'dirsearch', 'gobuster', 'wfuzz']);
const GUIDED_OPTION_TOOLS = new Set(['ffuf', 'x8', 'arjun', 'feroxbuster', 'dirsearch', 'gobuster', 'wfuzz']);
let guidedDrafts = new Map(), guidedSaved = new Map(), editingStage = null, editingPrefixDefault = '';
function isLaunchable(tool) {
  return Boolean(tool?.ready && tool.launch_command === 'run');
}
function needsToolOptions(tool) {
  return Boolean(tool?.installed && tool.launch_command === 'run'
    && (tool.required_options || []).length);
}
function readinessLabel(tool) {
  if (!tool) return 'not available';
  if (tool.ready) return 'ready';
  if (needsToolOptions(tool)) return 'needs options';
  return tool.installed ? 'not ready' : 'not installed';
}
function findingRows() {
  return state.findings || [];
}
function scriptRows() {
  const rows = (state.scripts || []).slice();
  const seen = new Set(rows.map(row => row.index));
  for (const candidate of state.candidates || []) {
    if (JS_TOOLS.includes(candidate.tool) && !seen.has(candidate.index)) rows.push(candidate);
  }
  return rows;
}
function secretRows() {
  return findingRows().filter(candidate => candidate.tool === 'deep-crawler' || JS_TOOLS.includes(candidate.tool));
}
function findingColumns(row, candidate) {
  let raw = candidate.raw;
  if (typeof raw === 'string') {
    if (raw.trimStart().startsWith('{')) {
      try { raw = JSON.parse(raw); } catch (error) { raw = null; }
    } else {
      const redacted = raw.trim().match(/^(.{1,120}?)\s*->\s*\[redacted\]/);
      raw = redacted ? { name: redacted[1] } : null;
    }
  }
  const record = raw && typeof raw === 'object' ? raw : {};
  const evidence = candidate.evidence && typeof candidate.evidence === 'object' ? candidate.evidence : {};
  const signature = record.name || record.signature || record.rule || record.rule_id
    || record.check || record.check_id || record['template-id'] || record.template_id
    || record.detector || record.type || evidence.rule || evidence.check || '—';
  const severity = text(record.severity || evidence.severity || 'unknown');
  cell(row, text(signature), 'muted');
  cell(row, '').appendChild(tag(severity, { critical: 'red', high: 'red', medium: 'amber', low: 'blue' }[severity.toLowerCase()] || ''));
}
const PHASES = [
  { key: 'scope', label: 'Scope', icon: 'shield' },
  { key: 'discover', label: 'Discover', icon: 'globe' },
  { key: 'map', label: 'Map', icon: 'layers' },
  { key: 'enumerate', label: 'Enumerate', icon: 'crosshair' },
  { key: 'validate', label: 'Validate', icon: 'check-circle' },
  { key: 'review', label: 'Review', icon: 'flag' }
];

const state = {
  page: 'mission', query: new URLSearchParams(), selectedWorkspace: '', workspaces: [], remoteWorkspaceBusy: false,
  status: null, jobs: [], candidates: [], findings: [], runs: [], monitors: [], events: [], audit: [],
  schedules: [], surface: null, activeProgress: null, runProgress: null, selectedRunId: null,
  resumePlan: null, resumePlanError: '', checkpointRuns: [],
  coverage: null, coverageLoaded: false, evidence: [], evidenceLoaded: false, readiness: [], deckGroups: [], toolsLoading: false,
  osint: null, tracking: null, trackingSelected: '', rotator: null, db: null,
  customTools: [], archetypes: [], recipes: [], presets: [], attacks: [], paramCatalog: null,
  bucketSets: {}, candidateByUrl: new Map(), selectedEndpoint: null, requestedEndpoint: null, endpointLookup: null, endpointLookupBusy: false, endpointFilter: 'all', endpointTab: 'overview', endpointLimit: 200,
  reviewBucket: 'all', parameterQuery: '', parameterBucket: '', review: { rows: [], counts: {}, total: 0 },
  lastReceipt: null, failures: 0, mutations: 0
};
let viewEpoch = 0, refreshing = false, refreshAgain = false, refreshTimer = null;
let toolsLoad = null;
let schemaSerial = 0, selectedTool = '', toolDefaultPrefix = '', toolPinnedPrefix = '', toolMetadata = {}, outputJob = null, outputNext = 0;
let workflowNodes = [], workflowPhaseByNode = new Map(), boundWorkflow = null, galleryKey = '', pendingDelete = null;
const toolDrafts = new Map();
let toastTimer = null;

class StaleResponse extends Error {}

function node(tag, className, value) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (value !== undefined) item.textContent = text(value);
  return item;
}
function add(parent, ...items) {
  for (const item of items) {
    if (item === null || item === undefined || item === false) continue;
    parent.append(typeof item === 'string' ? document.createTextNode(item) : item);
  }
  return parent;
}
function clear(id) {
  const item = $(id);
  if (item) item.replaceChildren();
  return item;
}
function setText(id, value) {
  const item = $(id);
  if (item) item.textContent = text(value);
}
function setValue(id, value) {
  const item = $(id);
  if (item) item.value = text(value);
}
function setTag(id, value, tone) {
  const item = $(id);
  if (!item) return;
  item.textContent = text(value);
  item.className = 'tag ' + (tone || '');
}
function icon(name, className) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('class', 'icon ' + (className || ''));
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(SVG_NS, 'use');
  use.setAttribute('href', '#i-' + name);
  svg.appendChild(use);
  return svg;
}
function action(label, fn, options = {}) {
  const item = document.createElement('button');
  item.type = 'button';
  item.className = 'btn ' + (options.className || '');
  if (options.title) item.title = options.title;
  item.disabled = Boolean(options.disabled);
  if (options.icon) item.appendChild(icon(options.icon, 'icon-sm'));
  if (label) add(item, label);
  if (fn) item.addEventListener('click', safely(fn));
  return item;
}
function cell(row, value, className) {
  const item = document.createElement('td');
  item.textContent = text(value);
  if (className) item.className = className;
  row.appendChild(item);
  return item;
}
function button(row, label, fn, className) {
  const item = document.createElement('td');
  const control = document.createElement('button');
  control.type = 'button';
  control.textContent = label;
  control.className = 'btn sm ' + (className || '');
  control.addEventListener('click', safely(fn));
  item.appendChild(control);
  row.appendChild(item);
}
function fill(id, rows, render, emptyText = 'no data') {
  const body = $(id);
  if (!body) return;
  body.replaceChildren();
  if (!rows || !rows.length) {
    const row = document.createElement('tr');
    const item = cell(row, emptyText, 'muted');
    item.colSpan = 12;
    body.appendChild(row);
    return;
  }
  for (const entry of rows) {
    const row = document.createElement('tr');
    try {
      render(row, entry);
    } catch (error) {
      cell(row, error.message || text(error), 'bad');
    }
    body.appendChild(row);
  }
}
function empty(container, title, detail) {
  if (!container) return;
  container.replaceChildren();
  const box = node('div', 'empty');
  add(box, node('b', '', title || 'Nothing here yet'), detail || '');
  container.appendChild(box);
}
function metric(parent, label, value, foot, className) {
  const card = node('div', 'metric');
  add(card, node('span', '', label), node('b', className || '', value), node('small', '', foot || ''));
  parent.appendChild(card);
}
function metrics(id, rows) {
  const root = clear(id);
  if (!root) return;
  for (const row of rows) metric(root, row.label, row.value, row.foot, row.tone);
}
function tag(value, tone) {
  const item = node('span', 'tag ' + (tone || ''), value);
  return item;
}
function statusTone(value) {
  const v = text(value).toLowerCase();
  if (['connected', 'ready', 'completed', 'complete', 'succeeded', 'verified', 'tested-clean', 'ok', 'running', 'done', 'in-scope', 'enforced', 'valid'].includes(v)) return 'green';
  if (['failed', 'error', 'unavailable', 'blocked', 'missing', 'not-run', 'out-of-scope', 'denied', 'invalid'].includes(v)) return 'red';
  if (['queued', 'paused', 'candidate', 'attempted', 'partial', 'mixed', 'not-applicable', 'warning', 'closing', 'needs options'].includes(v)) return 'amber';
  return '';
}
function number(id) {
  const item = $(id);
  if (!item) throw new Error('missing control ' + id);
  const raw = item.value.trim();
  if (!/^-?\d+$/.test(raw)) throw new Error(id + ' requires an integer');
  const value = Number(raw);
  if (!Number.isSafeInteger(value)) throw new Error(id + ' is outside the supported integer range');
  if (item.min && value < Number(item.min) || item.max && value > Number(item.max)) {
    throw new Error(id + ' must be between ' + item.min + ' and ' + item.max);
  }
  return value;
}
function jsonObject(raw, label) {
  let value;
  try {
    value = JSON.parse(raw.trim() || '{}');
  } catch (error) {
    throw new Error(label + ': ' + error.message);
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(label + ' must be a JSON object');
  return value;
}
function techText(items) {
  return (items || []).map(item => text(item.name) + (item.version ? ' ' + text(item.version) : '')).join(' · ');
}
function groupTechnologies(rows) {
  const groups = new Map();
  for (const item of rows || []) {
    const host = text(item.host).trim().toLowerCase();
    if (!host) continue;
    let group = groups.get(host);
    if (!group) {
      group = { host, urls: [], technologies: [], sources: [], seen: new Set(), status: null };
      groups.set(host, group);
    }
    if (item.url && !group.urls.includes(item.url)) group.urls.push(item.url);
    const status = Number(item.status);
    if (!group.status && liveStatus(status)) group.status = status;
    if (item.source && !group.sources.includes(item.source)) group.sources.push(item.source);
    const key = [text(item.name).toLowerCase(), text(item.version).toLowerCase()].join('\u0000');
    if (!group.seen.has(key)) {
      group.seen.add(key);
      group.technologies.push({ name: item.name, version: item.version, source: item.source });
    }
  }
  return [...groups.values()]
    .map(group => ({ host: group.host, urls: group.urls, technologies: group.technologies, sources: group.sources, status: group.status }))
    .sort((left, right) => left.host.localeCompare(right.host));
}
function techCell(row, items) {
  const item = document.createElement('td');
  item.className = 'muted';
  item.textContent = techText(items) || '—';
  item.title = techText(items);
  row.appendChild(item);
  return item;
}
function lookupGroupCell(row, items, kind) {
  const td = document.createElement('td');
  const values = (items || []).map(item => [text(item.name), text(item.version)].filter(Boolean).join(' ')).filter(Boolean);
  for (const [index, value] of values.entries()) {
    if (index) td.appendChild(document.createTextNode(' · '));
    const link = document.createElement('a');
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.href = kind === 'cve'
      ? 'https://nvd.nist.gov/vuln/search/results?query=' + encodeURIComponent(value) + '&search_type=all'
      : 'https://www.exploit-db.com/search?q=' + encodeURIComponent(value);
    link.textContent = value;
    td.appendChild(link);
  }
  if (!values.length) td.textContent = '—';
  row.appendChild(td);
  return td;
}
function timeValue(value) {
  if (!value) return '—';
  const numeric = Number(value);
  const date = Number.isFinite(numeric) ? new Date(numeric < 100000000000 ? numeric * 1000 : numeric) : new Date(value);
  if (Number.isNaN(date.getTime())) return text(value);
  return date.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
function elapsed(value) {
  const seconds = Number(value);
  if (!Number.isFinite(seconds) || seconds < 0) return '—';
  const total = Math.round(seconds);
  if (total < 10) return seconds.toFixed(1) + 's';
  if (total < 60) return total + 's';
  if (total < 3600) return Math.floor(total / 60) + 'm ' + (total % 60) + 's';
  const minutes = Math.round(total / 60);
  return Math.floor(minutes / 60) + 'h ' + (minutes % 60) + 'm';
}
function pretty(value) {
  return JSON.stringify(value, null, 2);
}
function asRows(value) {
  if (Array.isArray(value)) return value;
  if (!value || typeof value !== 'object') return [];
  for (const key of ['rows', 'items', 'candidates', 'jobs', 'events', 'runs', 'monitors', 'schedules',
    'archetypes', 'presets', 'recipes', 'profiles', 'bindings', 'workflows', 'tools', 'actions', 'results', 'records', 'evidence', 'data']) {
    if (Array.isArray(value[key])) return value[key];
  }
  return [];
}
function hostOf(value) {
  try { return new URL(value).host; } catch (error) { return text(value).split('/')[0]; }
}
function pathOf(value) {
  try {
    const parsed = new URL(value);
    return parsed.pathname + parsed.search || '/';
  } catch (error) { return text(value); }
}
function normalizeUrl(value) {
  try {
    const parsed = new URL(value);
    parsed.hash = '';
    parsed.searchParams.sort();
    return parsed.href;
  } catch (error) { return text(value); }
}
function message(value, kind) {
  const content = text(value);
  const status = $('msg');
  if (status) {
    status.textContent = content;
    status.className = kind === true ? 'ok' : kind === false ? 'bad' : 'muted';
  }
  const workflow = $('wf-msg');
  if (workflow) {
    workflow.textContent = content;
    workflow.className = 'notice section' + (kind === true ? ' good' : kind === false ? ' bad' : '');
  }
  const toast = $('toast');
  const toastText = $('toast-text');
  if (toast && toastText) {
    toastText.textContent = content;
    toast.className = 'toast show' + (kind === false ? ' bad' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toast.className = 'toast' + (kind === false ? ' bad' : ''); }, 3600);
  }
}
function safely(fn) {
  return async event => {
    try {
      await fn(event);
    } catch (error) {
      if (!(error instanceof StaleResponse)) message(error.message || text(error), false);
    }
  };
}
function bind(id, fn, event = 'click') {
  const item = $(id);
  if (item) item.addEventListener(event, safely(fn));
}
async function get(path) {
  const epoch = viewEpoch, token = TOKEN;
  const reply = await fetch(path, {
    credentials: 'same-origin', cache: 'no-store',
    headers: { Accept: 'application/json', 'X-Warden-Token': token }
  });
  const body = await reply.json().catch(() => ({}));
  if (epoch !== viewEpoch) throw new StaleResponse('workspace changed');
  if (!reply.ok || body.ok === false) throw new Error(body.error || reply.statusText || 'request failed');
  return body;
}
async function act(actionName, payload) {
  const epoch = viewEpoch, token = TOKEN;
  const reply = await fetch('/api/action', {
    method: 'POST', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-Warden-Token': token },
    body: JSON.stringify(Object.assign({ action: actionName }, payload || {}))
  });
  const body = await reply.json().catch(() => ({}));
  if (epoch !== viewEpoch) throw new StaleResponse('workspace changed');
  if (!reply.ok || body.ok === false) throw new Error(body.error || reply.statusText || 'action failed');
  if (body.session_token && body.session_token !== TOKEN) {
    TOKEN = body.session_token;
    viewEpoch += 1;
    clearWorkspaceState();
    refreshAgain = true;
  }
  return body.result;
}
function report(value, label) {
  state.lastReceipt = value;
  const body = $('action-result');
  if (body) body.textContent = (label ? label + '\n' : '') + pretty(value);
  syncClearButtons();
  setText('drawer-meta', label ? 'Last action · ' + label : 'Session activity');
  if (['export', 'save', 'diff', 'ingest'].includes(label) && $('report-result')) {
    $('report-result').textContent = pretty(value);
    if ($('report-note')) $('report-note').textContent = label + ' completed at ' + new Date().toLocaleTimeString();
  }
  renderDrawerActivity();
}
async function perform(then, actionName, payload) {
  const epoch = viewEpoch;
  state.mutations += 1;
  workspaceBusy();
  message('working: ' + actionName + '…');
  try {
    const result = await act(actionName, payload);
    report(result, actionName);
    if (['pipeline-preview', 'preset-preview'].includes(actionName)) renderPipelinePreview(result);
    if (RECEIPT_ACTIONS.has(actionName) && !document.querySelector('dialog[open]')) setDrawer(true);
    message('done: ' + actionName, true);
    if (then) await then(result);
    await refresh();
    return result;
  } catch (error) {
    if (!(error instanceof StaleResponse) && epoch === viewEpoch) message(error.message || text(error), false);
    throw error;
  } finally {
    state.mutations -= 1;
    workspaceBusy();
  }
}
function setDrawer(open) {
  const drawer = $('activity-drawer'), backdrop = $('drawer-backdrop');
  if (drawer) {
    drawer.classList.toggle('open', open);
    drawer.setAttribute('aria-hidden', String(!open));
  }
  if (backdrop) backdrop.classList.toggle('open', open);
}
function setSidebar(open) {
  $('app')?.classList.toggle('nav-open', open);
}
function openDialog(id) {
  const dialog = $(id);
  if (dialog && !dialog.open) dialog.showModal();
}
function closeDialog(id) {
  const dialog = $(id);
  if (dialog && dialog.open) dialog.close();
}
async function copyText(value) {
  const raw = text(value);
  if (navigator.clipboard && navigator.clipboard.writeText) {
    await navigator.clipboard.writeText(raw);
    message('Copied to clipboard.', true);
  } else {
    window.prompt('Copy:', raw);
  }
}
function workspaceBusy() {
  const busy = state.mutations > 0 || state.remoteWorkspaceBusy;
  for (const id of ['ws-select', 'ws-new', 'ws-new-inline', 'target-new', 'target-new-inline']) {
    if ($(id)) $(id).disabled = busy;
  }
  for (const id of ['ws-delete', 'ws-start']) {
    if ($(id)) $(id).disabled = busy || !state.selectedWorkspace;
  }
}
function syncClearButtons() {
  const domain = $('domain-clear'), subdomain = $('subdomain-clear'), result = $('result-clear');
  if (domain) domain.disabled = !(text($('domain-search')?.value).trim() || text($('domain-tech')?.value).trim());
  if (subdomain) subdomain.disabled = !(text($('subdomain-search')?.value).trim() || text($('subdomain-tech')?.value).trim() || text($('subdomain-status')?.value).trim());
  if ($('open-ports-clear')) $('open-ports-clear').disabled = !text($('open-ports-search')?.value).trim();
  if (result) result.disabled = !state.lastReceipt;
}
function setPipelineNotice(value, tone) {
  const item = $('pipeline-msg');
  if (!item) return;
  item.hidden = !value;
  item.className = 'notice section' + (tone === false ? ' amber' : tone === true ? ' good' : '');
  item.textContent = value ? text(value) : '';
}
function pipelinePath(verb) {
  const field = $('w-path');
  const path = field.value.trim();
  if (!path) {
    field.setAttribute('aria-invalid', 'true');
    field.focus();
    setPipelineNotice('Enter a pipeline file path before ' + verb + '.', false);
    return '';
  }
  field.removeAttribute('aria-invalid');
  setPipelineNotice('');
  return path;
}
function clearWorkspaceState() {
  for (const item of document.querySelectorAll('main input, main textarea, dialog input, dialog textarea')) {
    if (item.type === 'checkbox') item.checked = Boolean(item.defaultChecked);
    else item.value = '';
  }
  setValue('a-options', '{}');
  setValue('a-timeout', '0');
  setValue('a-interval', '3600');
  setValue('guided-max', '0');
  setValue('guided-timeout', '0');
  setValue('new-parallel', '0');
  setValue('new-host-parallel', '0');
  setValue('new-rate-cap', '0');
  setValue('new-host-rate-cap', '0');
  setValue('new-max-candidates', '0');
  setValue('new-max-output-lines', '0');
  setValue('scope-parallel', '0');
  setValue('scope-host-parallel', '0');
  setValue('schedule-interval', '86400');
  setValue('bbot-rate', '1');
  setValue('d-format-in', 'auto');
  setValue('w-max', '0');
  setValue('w-timeout', '0');
  setValue('wf-max-targets', '0');
  setValue('wf-timeout', '0');
  setValue('wf-interval', '86400');
  setValue('target-parallel', '0');
  setValue('target-host-parallel', '0');
  setValue('target-rate-cap', '0');
  setValue('target-host-rate-cap', '0');
  setValue('target-max-candidates', '0');
  setValue('target-max-output-lines', '0');
  clear('t-custom');
  clear('preset-select');
  clear('schedule-preset');
  state.status = null;
  state.db = null;
  state.jobs = [];
  state.candidates = [];
  state.candidatesLoaded = false;
  state.findings = [];
  state.scripts = [];
  state.runs = [];
  state.monitors = [];
  state.events = [];
  state.audit = [];
  state.schedules = [];
  state.surface = null;
  state.readiness = [];
  state.deckGroups = [];
  state.customTools = [];
  state.toolsLoading = false;
  state.osint = null;
  state.tracking = null;
  state.trackingSelected = '';
  state.rotator = null;
  state.activeProgress = null;
  state.runProgress = null;
  state.resumePlan = null;
  state.resumePlanError = '';
  state.checkpointRuns = [];
  state.selectedRunId = null;
  state.selectedEndpoint = null;
  state.requestedEndpoint = null;
  state.endpointLookup = null;
  state.endpointLookupBusy = false;
  state.endpointFilter = 'all';
  state.endpointTab = 'overview';
  state.reviewBucket = 'all';
  state.parameterQuery = '';
  state.parameterBucket = '';
  clear('guided-groups');
  const guidedOptionsRoot = $('guided-options');
  if (guidedOptionsRoot) {
    guidedOptionsRoot.replaceChildren();
    delete guidedOptionsRoot.dataset.signature;
  }
  state.coverage = null;
  state.coverageLoaded = false;
  state.evidence = [];
  state.evidenceLoaded = false;
  state.candidateByUrl = new Map();
  state.selectedWorkspace = '';
  state.lastReceipt = null;
  state.review = { rows: [], counts: {}, total: 0 };
  boundWorkflow = null;
  workflowNodes = [];
  workflowPhaseByNode = new Map();
  guidedDrafts.clear();
  guidedSaved.clear();
  editingStage = null;
  galleryKey = '';
  selectedTool = '';
  toolDefaultPrefix = '';
  toolPinnedPrefix = '';
  setPinnedPrefixNote();
  toolMetadata = {};
  toolDrafts.clear();
  schemaSerial += 1;
  outputJob = null;
  outputNext = 0;
  pendingDelete = null;
  for (const id of ['jobs', 'runs', 'monitors', 'events', 'audit', 'coverage-rows', 'evidence-rows', 't-ready',
    'surface-rows', 'surface-endpoints', 'tech-rows', 'open-ports-rows', 'domain-rows', 'subdomain-rows',
    'osint-records', 'osint-hosts', 'osint-status', 'rotator-sources', 'rotator-pool',
    'domain-tech-options', 'subdomain-tech-options', 'wf-schedules-rows', 'validator-candidates']) {
    clear(id);
  }
  for (const id of ['out', 'evidence-detail', 'action-result', 'report-result']) setText(id, '');
  if ($('gallery')) $('gallery').replaceChildren();
  if ($('tool-form')) $('tool-form').replaceChildren();
  setText('schema-note', 'Choose a tool to load this workspace’s controls.');
  setText('out-meta', 'select Output on a job');
  if ($('out-next')) $('out-next').disabled = true;
  for (const id of ['workspace-new-dialog', 'workspace-delete-dialog', 'output-dialog', 'tool-launch-dialog', 'stage-edit-dialog', 'exploit-dialog']) closeDialog(id);
  setDrawer(false);
  // Repaint from the cleared state, exactly as a completed refresh would. Nav
  // badges and counters read these fields, so without this the previous
  // workspace's numbers stay on screen until a later refresh succeeds - which
  // never happens for a stopped daemon.
  renderShell();
  renderPage();
  syncClearButtons();
  message('Workspace changed. Loading its independent state.');
}
async function loadWorkspaces() {
  const data = await get('/api/workspaces');
  state.workspaces = data.profiles || [];
  state.remoteWorkspaceBusy = Boolean(data.busy);
  state.selectedWorkspace = data.selected || '';
  const select = $('ws-select');
  if (select) {
    select.replaceChildren();
    for (const profile of state.workspaces) {
      const option = document.createElement('option');
      option.value = profile.name;
      const retained = profile.retained || {};
      const keepsData = Boolean(retained.candidate_bytes || retained.results_archives);
      option.textContent = profile.name + ' · ' + (profile.state || 'unknown') + (keepsData ? ' · data retained' : '');
      select.appendChild(option);
    }
    if (!select.options.length) {
      const option = document.createElement('option');
      option.value = '';
      option.textContent = 'No profiles — create one';
      select.appendChild(option);
    }
    select.value = state.selectedWorkspace || '';
  }
  workspaceBusy();
  return data;
}
async function switchWorkspace(name) {
  if (!name || name === state.selectedWorkspace) return;
  state.mutations += 1;
  workspaceBusy();
  try {
    const result = await act('workspace-switch', { name });
    report(result, 'workspace-switch');
    state.selectedWorkspace = name;
    if ($('ws-select')) $('ws-select').value = name;
    clearWorkspaceState();
    await reloadWorkspaceClients();
    await refresh();
    message('Switched to ' + name + '.', true);
  } catch (error) {
    await loadWorkspaces().catch(() => {});
    throw error;
  } finally {
    state.mutations -= 1;
    workspaceBusy();
  }
}
function loadTools() {
  const epoch = viewEpoch;
  if (toolsLoad && toolsLoad.epoch === epoch) return toolsLoad.promise;
  state.toolsLoading = true;
  const task = (async () => {
    const data = await get('/api/tools');
    state.deckGroups = Array.isArray(data.groups) ? data.groups : [];
    state.readiness = Array.isArray(data.readiness) ? data.readiness : [];
    state.customTools = Array.isArray(data.custom) ? data.custom : [];
    const names = clear('tool-names');
    if (names) {
      const transform = document.createElement('option');
      transform.value = 'url-triage';
      names.appendChild(transform);
      for (const tool of state.readiness) {
        const option = document.createElement('option');
        option.value = tool.tool;
        names.appendChild(option);
      }
    }
    const custom = $('t-custom');
    if (custom) {
      const previous = custom.value;
      custom.replaceChildren();
      for (const tool of state.customTools) {
        const option = document.createElement('option');
        option.value = tool.name;
        option.textContent = tool.name;
        custom.appendChild(option);
      }
      if (previous) custom.value = previous;
    }
    renderDeck();
    renderGuidedTools();
    renderReadiness();
    renderValidatorTools();
  })();
  const promise = task.finally(() => {
    if (toolsLoad && toolsLoad.promise === promise) {
      toolsLoad = null;
      state.toolsLoading = false;
      if (state.page === 'tools' || state.page === 'validators') {
        renderDeck();
        renderGuidedTools();
        renderReadiness();
      }
    }
  });
  toolsLoad = { epoch, promise };
  return promise;
}
async function loadRecipes() {
  const data = await get('/api/recipes');
  state.recipes = asRows(data);
  const select = $('w-recipe');
  if (!select) return;
  const previous = select.value;
  select.replaceChildren();
  for (const recipe of state.recipes) {
    const option = document.createElement('option');
    option.value = recipe.name || recipe;
    option.textContent = recipe.name || recipe;
    select.appendChild(option);
  }
  if (previous) select.value = previous;
}
async function loadPresets() {
  const data = await get('/api/presets');
  state.presets = asRows(data);
  renderPresetOptions();
  renderPresetCards();
}
async function loadArchetypes() {
  const data = await get('/api/workflow-archetypes');
  state.archetypes = Array.isArray(data.archetypes) ? data.archetypes : [];
  renderArchetypes();
}
async function loadParamCatalog() {
  const data = await get('/api/param-catalog');
  state.paramCatalog = data;
  state.bucketSets = {};
  const categories = data.categories || {};
  for (const [name, meta] of Object.entries(categories)) {
    state.bucketSets[name] = new Set((meta.parameters || []).map(value => text(value).toLowerCase()));
  }
  const select = $('parameter-bucket');
  if (select) {
    const previous = select.value;
    select.replaceChildren();
    const all = document.createElement('option');
    all.value = '';
    all.textContent = 'All buckets';
    select.appendChild(all);
    for (const bucket of MANUAL_BUCKETS) {
      const option = document.createElement('option');
      option.value = bucket;
      option.textContent = categories[bucket]?.label || BUCKET_FALLBACK[bucket];
      select.appendChild(option);
    }
    select.value = previous;
  }
  renderParameters();
}
async function loadParamAttacks() {
  const data = await get('/api/param-attacks');
  state.attacks = Array.isArray(data.attacks) ? data.attacks : asRows(data);
  renderPlaybooks();
}
async function loadWorkflowBinding() {
  const profile = state.selectedWorkspace || $('ws-select')?.value;
  if (!profile) {
    boundWorkflow = null;
    renderWorkflowBinding();
    return;
  }
  const data = await get('/api/workflow-binding?profile=' + encodeURIComponent(profile));
  boundWorkflow = data.binding || null;
  renderWorkflowBinding();
}
async function loadSchedules() {
  const data = await get('/api/pipeline-schedules');
  state.schedules = asRows(data);
  renderSchedules();
}
async function reloadWorkspaceClients() {
  await loadWorkspaces();
  await Promise.allSettled([
    loadRecipes(), loadPresets(), loadArchetypes(), loadWorkflowBinding(), loadSchedules(),
    loadParamCatalog(), loadParamAttacks()
  ]);
  // Readiness scans every installed tool and can be slow on WSL PATH mounts.
  // Start it in the background so the first refresh can connect the console;
  // the tool pages render as soon as this promise lands.
  loadTools().catch(() => {});
}
function reviewRows() {
  const rows = [];
  const seen = new Set();
  const counts = {};
  for (const bucket of MANUAL_BUCKETS) counts[bucket] = 0;
  const categories = state.paramCatalog?.categories || {};
  const endpoints = endpointList();
  for (const endpoint of endpoints) {
    const params = (endpoint.params || []).map(value => text(value).toLowerCase());
    if (!params.length) continue;
    for (const bucket of MANUAL_BUCKETS) {
      const known = state.bucketSets[bucket];
      if (!known || !known.size) continue;
      const matches = new Set(params.filter(name => known.has(name)));
      if (!matches.size) continue;
      for (const name of matches) {
        // One prompt per parameter name: the value varies per URL and is what
        // the eventual test supplies, so a sample URL is enough here.
        const key = bucket + ':' + name;
        if (seen.has(key)) continue;
        seen.add(key);
        counts[bucket] += 1;
        rows.push({
          bucket, label: categories[bucket]?.label || BUCKET_FALLBACK[bucket],
          url: endpoint.url, param: name,
          source: findCandidate(endpoint.url)?.tool || 'surface',
          scope: state.status?.scope_enforced ? 'in-scope' : 'check scope'
        });
      }
    }
  }
  rows.sort((left, right) => MANUAL_BUCKETS.indexOf(left.bucket) - MANUAL_BUCKETS.indexOf(right.bucket) || left.param.localeCompare(right.param));
  return { rows, counts, total: rows.length };
}
function currentReview() {
  state.review = reviewRows();
  return state.review;
}
function findCandidate(url) {
  if (!url) return null;
  const normalized = normalizeUrl(url);
  return state.candidateByUrl.get(normalized) || state.candidates.find(item => normalizeUrl(item.value) === normalized) || null;
}
function candidateIndex(url) {
  const candidate = findCandidate(url);
  return candidate && Number.isInteger(candidate.index) ? candidate.index : null;
}
function buildCandidateIndex() {
  state.candidateByUrl = new Map();
  for (const candidate of state.candidates.concat(state.findings)) {
    if (candidate.value) state.candidateByUrl.set(normalizeUrl(candidate.value), candidate);
  }
}
function bucketForParameter(name) {
  const lower = text(name).toLowerCase();
  for (const bucket of MANUAL_BUCKETS) {
    if (state.bucketSets[bucket]?.has(lower)) return bucket;
  }
  return '';
}
function renderDrawerActivity() {
  const root = clear('drawer-activity');
  if (!root) return;
  const rows = state.audit.slice(-7).reverse();
  if (rows.length) {
    const list = node('div', 'mini-list');
    for (const row of rows) {
      const item = node('div', 'mini-item');
      const dot = node('span', 'dot');
      const copy = node('div', 'copy');
      add(copy, node('b', '', row.action || row.kind || 'action'));
      add(copy, node('span', '', (row.ok === false ? 'failed' : 'ok') + ' · ' + timeValue(row.time)));
      add(item, dot, copy);
      list.appendChild(item);
    }
    root.appendChild(list);
  } else {
    empty(root, 'No actions yet', 'Responses and paths from daemon actions appear here.');
  }
}
function renderShell() {
  const status = state.status;
  const selected = state.selectedWorkspace || 'No workspace';
  setText('sidebar-workspace', selected);
  setTag('sidebar-mode', status?.paused ? 'PAUSED' : status ? 'LIVE' : 'IDLE', status?.paused ? 'amber' : status ? 'green' : '');
  setText('sidebar-scope', status?.scope_enforced ? 'Scope enforced' : status ? 'Scope not enforced' : 'Scope status');
  setText('sidebar-scope-count', status ? String((status.scope_rules || []).length) + ' rules' : '—');
  setText('sidebar-daemon', selected === 'No workspace' ? 'No daemon selected' : selected);
  setText('sidebar-daemon-meta', status ? (status.native_mode ? 'native · loopback' : 'metered · loopback') : 'loopback only');
  const dot = $('sidebar-dot');
  if (dot) dot.className = 'live-dot ' + (status ? 'ok' : 'bad');
  const connection = $('state');
  if (connection) {
    connection.className = 'status-pill ' + (status ? 'ok' : 'bad');
    connection.textContent = '';
    add(connection, node('span', 'dot'), status ? (status.closing ? 'closing' : 'connected') : 'reconnecting');
  }
  setText('mode', status ? (status.native_mode ? 'native execution' : 'metered execution') : '—');
  setText('proto', status ? 'protocol ' + (status.protocol?.version || '?') : '—');
  renderRotatorControl();
  if ($('btn-pause')) $('btn-pause').disabled = !status || Boolean(status.paused);
  if ($('btn-resume')) $('btn-resume').disabled = !status || !status.paused;
  const nav = {
    'nav-endpoints': state.surface?.endpoints_active ?? endpointList().length,
    'nav-parameters': state.surface?.parameters_total ?? parameterRows().length,
    'nav-open-ports': state.surface?.open_ports_total || 0,
    'nav-domains': state.surface?.domains_total || 0,
    'nav-subdomains': state.surface?.subdomains_total || 0,
    'nav-osint': state.osint?.records_total || 0,
    'nav-tracking': state.tracking?.shared || 0,
    'nav-rotator': state.rotator?.pool_size || 0,
    'nav-runs': state.runs.length,
    'nav-jobs': Number.isFinite(Number(state.status?.running_jobs))
      ? Number(state.status.running_jobs) + Number(state.status?.queued_jobs || 0)
      : state.jobs.filter(job => ['running', 'queued'].includes(job.state)).length,
    'nav-review': currentReview().total,
    'nav-tools': state.readiness.filter(tool => !tool.ready && !tool.optional).length
  };
  for (const [id, value] of Object.entries(nav)) {
    const item = $(id);
    if (!item) continue;
    item.textContent = String(value);
    item.classList.toggle('zero', !value);
  }
  renderDrawerActivity();
}
function renderRotatorControl() {
  const data = state.rotator;
  const running = Boolean(data?.running);
  const gateway = data?.gateway;
  const gatewayReady = Boolean(data?.gateway_ready);
  const label = !data ? 'IP rotator off'
    : data.available ? (gatewayReady ? 'IP rotator · ' + (data.pool_size || 0) + ' live' : 'IP rotator · pool ready')
    : running ? 'IP rotator · starting'
    : data.state === 'failed' ? 'IP rotator failed' : 'IP rotator ' + text(data.state || 'off');
  const pill = $('rotator-state');
  if (pill) {
    pill.className = 'status-pill ' + (data?.available ? (gatewayReady ? 'ok' : 'warn') : running ? 'warn' : data?.state === 'failed' ? 'bad' : '');
    pill.replaceChildren();
    add(pill, node('span', 'dot'), label);
    pill.title = data?.last_error
      || (gateway?.proxy ? 'mubeng rotation gateway at ' + gateway.proxy : 'mubeng rotation gateway is not running');
  }
  const toggle = $('rotator-toggle');
  if (toggle) {
    toggle.disabled = !state.status;
    toggle.classList.toggle('on', Boolean(data?.available));
    toggle.title = running ? 'Stop IP rotation and the mubeng gateway' : 'Start the mubeng rotation gateway';
  }
  setText('rotator-toggle-label', running ? 'Stop' : 'Start');
}
async function loadPageJobs() {
  const filter = text($('jobs-state-filter')?.value);
  return get('/api/jobs?limit=200&active_first=1'
    + (filter ? '&state=' + encodeURIComponent(filter) : ''));
}
async function refresh() {
  if (refreshing) { refreshAgain = true; return; }
  if (!TOKEN) {
    renderShell();
    return;
  }
  refreshing = true;
  const epoch = viewEpoch;
  try {
    await loadWorkspaces();
    // Snapshot the route after the workspace wait. A navigation can happen
    // while workspaces load, and the old run id must not be paired with a new
    // page (or null) when the parallel requests start.
    const page = state.page;
    const selectedRunId = state.selectedRunId;
    const selectedLive = page === 'run-detail' && Boolean(selectedRunId);
    const osintKind = page === 'osint' ? text($('osint-kind')?.value) : '';
    const osintQuery = page === 'osint' ? text($('osint-search')?.value).trim() : '';
    const subdomainQuery = page === 'subdomains' ? text($('subdomain-search')?.value).trim() : '';
    const endpointQuery = page === 'endpoints' ? text($('endpoint-search')?.value).trim() : '';
    const requestedEndpoint = page === 'endpoints' && state.endpointLookup
      ? state.endpointLookup.slice(0, 256) : '';
    const endpointSearch = endpointQuery || requestedEndpoint;
    const endpointLimit = page === 'endpoints'
      ? Math.max(200, Math.min(10000, Number(state.endpointLimit) || 200)) : 200;
    const surfacePath = '/api/surface?limit=1000'
      + '&endpoint_limit=' + endpointLimit + '&endpoint_offset=0'
      + (subdomainQuery ? '&search=' + encodeURIComponent(subdomainQuery) : '')
      + (endpointSearch ? '&endpoint_search=' + encodeURIComponent(endpointSearch) : '');
    const trackingShared = page === 'tracking' && Boolean($('tracking-shared')?.checked);
    const trackingPath = '/api/tracking?limit=200' + (trackingShared ? '&shared_only=1' : '');
    const osintPath = '/api/osint?limit=500'
      + (osintKind ? '&kind=' + encodeURIComponent(osintKind) : '')
      + (osintQuery ? '&search=' + encodeURIComponent(osintQuery) : '');
    // Candidate lists scan the durable log; only the pages that render each
    // list fetch it. The scripts filter scans every stored candidate and must
    // not block Jobs, Endpoints, or navigation on other pages.
    const needsCandidates = ['mission', 'assets', 'screenshots', 'endpoints', 'parameters',
      'javascript', 'content', 'review', 'validators', 'findings', 'reports'].includes(page);
    const loadCandidates = needsCandidates;
    const loadFindings = ['mission', 'validators', 'findings', 'javascript'].includes(page);
    const loadScripts = page === 'javascript';
    const optional = promise => promise.catch(() => null);
    const [status, jobs, candidates, findings, scripts, surface, runs, monitors, events, audit, schedules, osint, rotator, progress, db, tracking] = await Promise.all([
      get('/api/status'),
      optional(page === 'jobs' ? loadPageJobs() : get('/api/jobs?limit=200&active_first=1')),
      loadCandidates ? optional(get('/api/candidates?limit=200')) : Promise.resolve(null),
      loadFindings ? optional(get('/api/candidates?limit=200&kind=finding_candidate')) : Promise.resolve(null),
      loadScripts ? optional(get('/api/candidates?limit=200&scripts=1')) : Promise.resolve(null),
      optional(get(surfacePath)),
      optional(get('/api/runs')),
      optional(get('/api/monitors')),
      optional(get('/api/events?limit=100')),
      optional(get('/api/audit')),
      optional(get('/api/pipeline-schedules')),
      optional(get(osintPath)),
      optional(get('/api/iprotator?limit=200')),
      selectedLive ? get('/api/run-progress?run=' + encodeURIComponent(selectedRunId)).catch(() => null) : Promise.resolve(null),
      page === 'database' ? optional(get('/api/db')) : Promise.resolve(null),
      page === 'tracking' ? optional(get(trackingPath)) : Promise.resolve(null)
    ]);
    if (epoch !== viewEpoch || state.page !== page || state.selectedRunId !== selectedRunId) return;
    state.status = status;
    if (jobs) state.jobs = asRows(jobs);
    if (candidates) { state.candidates = asRows(candidates); state.candidatesLoaded = true; }
    if (findings) state.findings = asRows(findings);
    if (scripts) state.scripts = asRows(scripts);
    if (surface) { state.surface = surface; state.endpointLookupBusy = false; }
    if (runs) state.runs = asRows(runs);
    if (monitors) state.monitors = asRows(monitors);
    if (events) state.events = Array.isArray(events) ? events : (events.events || []);
    if (audit) state.audit = Array.isArray(audit) ? audit : [];
    if (schedules) state.schedules = asRows(schedules);
    if (osint) state.osint = osint;
    if (tracking) state.tracking = tracking;
    if (rotator) state.rotator = rotator;
    if (db) state.db = db;
    if (selectedRunId && progress) state.runProgress = progress;
    if (state.page === 'run-detail' && selectedRunId) {
      await refreshResumePlan(state.runs.find(item => item.id === selectedRunId));
    }
    if (epoch !== viewEpoch || state.page !== page || state.selectedRunId !== selectedRunId) return;
    buildCandidateIndex();
    await loadActiveProgress();
    if (epoch !== viewEpoch || state.page !== page) return;
    setText('stamp', new Date().toLocaleTimeString());
    state.failures = 0;
    renderShell();
    renderPage();
  } catch (error) {
    if (!(error instanceof StaleResponse) && epoch === viewEpoch) {
      state.failures += 1;
      const connection = $('state');
      if (connection) {
        connection.className = 'status-pill bad';
        connection.textContent = '';
        add(connection, node('span', 'dot'), state.failures > 1 ? 'daemon unavailable' : 'reconnecting');
      }
      setText('sidebar-daemon', 'Connection problem');
      setText('sidebar-daemon-meta', error.message || text(error));
    }
  } finally {
    refreshing = false;
    if (refreshAgain) {
      refreshAgain = false;
      queueMicrotask(() => refresh());
    }
  }
}
async function loadActiveProgress() {
  const run = state.runs.find(item => ['running', 'queued'].includes(item.state))
    || (state.page === 'mission' ? state.runs[state.runs.length - 1] : null);
  if (!run) { state.activeProgress = null; return; }
  if (state.selectedRunId === run.id && state.runProgress) { state.activeProgress = state.runProgress; return; }
  try {
    state.activeProgress = await get('/api/run-progress?run=' + encodeURIComponent(run.id));
  } catch (error) {
    state.activeProgress = null;
  }
}
function renderPage() {
  switch (state.page) {
    case 'mission': renderMission(); break;
    case 'scope': renderScope(); break;
    case 'activity': renderActivity(); break;
    case 'assets': renderSurface(); break;
    case 'open-ports': renderOpenPorts(); break;
    case 'domains': renderDomains(); break;
    case 'subdomains': renderSubdomains(); break;
    case 'osint': renderOsint(); break;
    case 'tracking': renderTracking(); break;
    case 'technologies': renderTechnologies(); break;
    case 'screenshots': renderGallery(state.candidates); break;
    case 'endpoints': renderEndpoints(); break;
    case 'parameters': renderParameters(); renderPlaybooks(); break;
    case 'javascript': renderJavaScript(); break;
    case 'content': renderContent(); break;
    case 'workflows': renderWorkflows(); break;
    case 'builder': renderBuilder(); break;
    case 'runs': renderRuns(); break;
    case 'run-detail': renderRunDetail(); break;
    case 'jobs': renderJobs(); break;
    case 'schedules': renderSchedules(); renderMonitors(); break;
    case 'review': renderReview(); break;
    case 'validators': renderValidators(); break;
    case 'findings': renderFindings(); break;
    case 'reports': renderReports(); break;
    case 'coverage': renderCoverage(); break;
    case 'tools': renderDeck(); renderReadiness(); break;
    case 'rotator': renderRotator(); break;
    case 'database': renderDatabase(); break;
    case 'settings': renderSettings(); break;
    default: break;
  }
}
function renderDeck() {
  const root = clear('deck-groups');
  if (!root) return;
  const search = text($('deck-search')?.value).trim().toLowerCase();
  let total = 0;
  for (const group of state.deckGroups) {
    const tools = (group.tools || []).filter(tool =>
      !search || text(tool.tool).toLowerCase().includes(search) || text(group.label || group.name).toLowerCase().includes(search));
    total += tools.length;
    if (!tools.length) continue;
    const wrap = node('div', 'deck-group');
    const title = node('div', 'deck-title', (group.label || group.name) + ' · ' + tools.filter(isLaunchable).length + '/' + tools.length + ' launchable');
    const grid = node('div', 'deck-grid');
    for (const tool of tools) {
      const launchable = isLaunchable(tool);
      const card = document.createElement('button');
      card.type = 'button';
      card.className = 'tool-card ' + (launchable ? 'ready' : '');
      const sourceOnly = tool.launch_command === 'run-source';
      const integration = tool.ready && ['launch-bbot', 'run-trickest'].includes(tool.launch_command);
      const stateLabel = launchable ? 'ready' : sourceOnly ? 'source only' : integration ? 'integration' : readinessLabel(tool);
      card.title = (tool.reasons || []).join('; ') || (sourceOnly ? 'Use the source-job command; this is not a target scanner' : integration ? 'Use the dedicated integration flow' : 'Ready');
      const top = node('span', 'tool-top');
      add(top, node('span', 'name', tool.tool), node('span', 'state', stateLabel));
      add(card, top, node('span', 'cat', text(tool.category || group.label || 'tool')));
      card.addEventListener('click', safely(() => {
        if (!launchable) {
          if (sourceOnly) { message(tool.tool + ' is a source job; use the source-job CLI instead of the target launcher.', false); return; }
          if (integration) { message(tool.tool + ' uses a dedicated integration flow; open the integration controls.', false); return; }
          const reason = (tool.reasons || []).join('; ') || 'unknown blocker';
          if (tool.launch_command !== 'run') {
            message(tool.tool + ' is not launchable here: ' + reason, false);
            return;
          }
          if (needsToolOptions(tool)) {
            openToolDialog(tool.tool);
            return;
          }
          const attach = confirm(tool.tool + ' is not ready here (' + reason + ').\n\n'
            + 'Run it outside Warden and attach its output file instead? '
            + 'Each line is parsed with the same ' + tool.tool + ' parser Warden\'s own run would use, '
            + 'so it becomes a normal, scope-gated candidate -- nothing here executes the tool or the file.');
          if (!attach) return;
          const target = (prompt('In-scope target for this attached output:') || '').trim();
          if (!target) return;
          const path = (prompt('Path to the ' + tool.tool + ' output file (on this machine, readable by Warden):') || '').trim();
          if (!path) return;
          perform(null, 'attach', { tool: tool.tool, path, target });
          return;
        }
        openToolDialog(tool.tool);
      }));
      grid.appendChild(card);
    }
    add(wrap, title, grid);
    root.appendChild(wrap);
  }
  if (!total) {
    if (state.toolsLoading && !state.readiness.length) {
      empty(root, 'Loading readiness…', 'The daemon is checking each installed tool. Other pages stay usable.');
    } else {
      empty(root, 'No tools match', 'Clear the filter or reload readiness from the daemon.');
    }
  }
  setText('deck-note', total
    ? total + ' tool(s) shown. Selecting a card only loads its controls; it launches nothing.'
    : state.toolsLoading ? 'Loading tool readiness…' : '0 tool(s) shown.');
}
function renderReadinessRow(row, tool) {
  cell(row, tool.tool);
  cell(row, tool.binary, 'muted mono');
  cell(row, tool.installed ? 'installed' : 'absent', tool.installed ? 'ok' : 'bad');
  const access = tool.ready ? (tool.launch_command === 'run' ? 'yes' : tool.launch_command === 'run-source' ? 'source' : 'integration') : 'no';
  cell(row, access, tool.ready ? 'ok' : 'warn');
  cell(row, tool.execution || 'unverified', tool.execution === 'verified' ? 'ok' : 'muted');
  cell(row, (tool.reasons || []).join('; '), 'muted');
}
function renderReadiness() {
  const filter = $('t-ready-filter')?.value || '';
  const rows = state.readiness.filter(tool => !tool.optional && (!filter || (filter === 'ready' ? tool.ready : !tool.ready)));
  fill('t-ready', rows, renderReadinessRow, 'No readiness rows.');
  fill('t-ready-optional', state.readiness.filter(tool => tool.optional), renderReadinessRow, 'No optional tools.');
  const smokeRows = state.readiness.filter(tool => tool.launch_command === 'run');
  const verified = smokeRows.filter(tool => tool.execution === 'verified').length;
  setText('readiness-note', state.readiness.length
    ? verified + ' of ' + smokeRows.length + ' adapter tools have a smoke card for this build.'
    : state.toolsLoading ? 'Loading tool readiness…' : 'Exact reasons are shown before launch.');
  setText('validator-note', state.readiness.length
    ? state.readiness.filter(tool => VALIDATOR_TOOLS.includes(tool.tool) && tool.ready).length + ' of ' + VALIDATOR_TOOLS.length + ' validation adapters ready; xss-chrome proves a popup, it does not guess from a reflection.'
    : 'Readiness has not loaded.');
}
function renderGuidedTools() {
  const root = $('guided-groups');
  if (!root) return;
  const hadSelection = root.children.length > 0;
  const previous = new Set([...root.querySelectorAll('input[type=checkbox]:checked')].map(input => input.value));
  root.replaceChildren();
  const byName = new Map(state.readiness.map(tool => [tool.tool, tool]));
  for (const group of GUIDED_GROUPS) {
    const wrap = node('div', 'guided-group');
    add(wrap, node('div', 'g-title', group.label));
    for (const name of group.tools) {
      const tool = byName.get(name);
      const installed = tool ? tool.installed !== false : false;
      const label = node('label', 'guided-tool ' + (tool?.ready ? 'ready' : installed ? '' : 'missing'));
      const input = document.createElement('input');
      input.type = 'checkbox';
      input.value = name;
      input.id = 'guided-' + name;
      input.disabled = !installed;
      input.checked = installed && (hadSelection ? previous.has(name) : GUIDED_DEFAULTS.has(name));
      input.addEventListener('change', updateGuidedNote);
      add(label, input, node('span', '', name), node('span', 'state', readinessLabel(tool)));
      wrap.appendChild(label);
    }
    root.appendChild(wrap);
  }
  updateGuidedNote();
}
function guidedReadiness(name) {
  return state.readiness.find(tool => tool.tool === name) || {};
}
function hasOwn(value, key) {
  return Object.prototype.hasOwnProperty.call(value || {}, key);
}
function rememberGuidedInput(tool, key, value) {
  const draft = guidedDrafts.get(tool) || {};
  draft[key] = value;
  guidedDrafts.set(tool, draft);
}
function renderGuidedOptions() {
  const root = $('guided-options');
  if (!root) return;
  const chosen = [...document.querySelectorAll('#guided-groups input[type=checkbox]:checked')].map(input => input.value);
  const signature = state.readiness.length + '|' + chosen.join(',');
  if (root.dataset.signature === signature) return;
  root.dataset.signature = signature;
  root.replaceChildren();
  for (const name of chosen) {
    const tool = guidedReadiness(name);
    const saved = guidedSaved.get(name) || {};
    const draft = guidedDrafts.get(name) || {};
    const card = node('div', 'guided-option');
    card.dataset.tool = name;
    const head = node('div', 'head');
    add(head, node('b', '', name), node('span', 'state ' + (tool.ready ? 'ok' : ''), readinessLabel(tool)));
    card.appendChild(head);
    const fields = node('div', 'fields');
    const prefixLabel = node('label', 'field', 'Prefix flags');
    const prefixInput = document.createElement('input');
    prefixInput.autocomplete = 'off';
    prefixInput.spellcheck = false;
    prefixInput.maxLength = 8192;
    prefixInput.dataset.option = 'prefix';
    const savedPrefix = hasOwn(saved, 'prefix_flags') ? saved.prefix_flags : saved.native_args;
    const prefixDefault = String(tool.default_prefix_flags ?? '');
    const prefixBaseline = savedPrefix !== undefined && savedPrefix !== null ? String(savedPrefix) : prefixDefault;
    const prefixValue = draft.prefix !== undefined ? draft.prefix : prefixBaseline;
    prefixInput.value = prefixValue;
    prefixInput.dataset.baseline = prefixBaseline;
    prefixInput.dataset.dirty = draft.prefix !== undefined && draft.prefix !== prefixBaseline ? '1' : '';
    prefixInput.placeholder = prefixDefault || 'additional flags';
    prefixInput.addEventListener('input', () => {
      prefixInput.dataset.dirty = prefixInput.value !== prefixInput.dataset.baseline ? '1' : '';
      rememberGuidedInput(name, 'prefix', prefixInput.value);
    });
    prefixLabel.appendChild(prefixInput);
    fields.appendChild(prefixLabel);
    const wantsWordlist = GUIDED_OPTION_TOOLS.has(name) || tool.default_inputs?.wordlist;
    let wordlistInput = null;
    if (wantsWordlist) {
      const wordLabel = node('label', 'field', 'Wordlist');
      wordlistInput = document.createElement('input');
      wordlistInput.autocomplete = 'off';
      wordlistInput.dataset.option = 'wordlist';
      const savedWordlist = saved.wordlist !== undefined && saved.wordlist !== null ? String(saved.wordlist) : '';
      const wordlistDefault = String(tool.default_inputs?.wordlist ?? '');
      const wordlistBaseline = savedWordlist || wordlistDefault;
      const wordlistValue = draft.wordlist !== undefined ? draft.wordlist : wordlistBaseline;
      wordlistInput.value = wordlistValue;
      wordlistInput.dataset.baseline = wordlistBaseline;
      wordlistInput.dataset.dirty = draft.wordlist !== undefined && draft.wordlist !== wordlistBaseline ? '1' : '';
      wordlistInput.placeholder = wordlistDefault || 'wordlist path';
      wordlistInput.addEventListener('input', () => {
        wordlistInput.dataset.dirty = wordlistInput.value !== wordlistInput.dataset.baseline ? '1' : '';
        rememberGuidedInput(name, 'wordlist', wordlistInput.value);
      });
      wordLabel.appendChild(wordlistInput);
      fields.appendChild(wordLabel);
    }
    card.appendChild(fields);
    root.appendChild(card);
    if (!guidedSaved.has(name)) {
      guidedSaved.set(name, {});
      get('/api/tool-defaults?tool=' + encodeURIComponent(name)).then(data => {
        const options = data.options || {};
        guidedSaved.set(name, options);
        // Re-rendering the tool selection replaces cards, so apply the saved
        // defaults to whichever card is live now, not to the closed-over one.
        const live = $('guided-options')?.querySelector('.guided-option[data-tool="' + name + '"]');
        if (!live) return;
        const livePrefix = live.querySelector('input[data-option="prefix"]');
        const liveWordlist = live.querySelector('input[data-option="wordlist"]');
        const savedPrefix = hasOwn(options, 'prefix_flags') ? options.prefix_flags : options.native_args;
        if (livePrefix && savedPrefix !== undefined && savedPrefix !== null && livePrefix.dataset.dirty !== '1') {
          livePrefix.value = String(savedPrefix);
          livePrefix.dataset.baseline = livePrefix.value;
        }
        if (liveWordlist && options.wordlist && liveWordlist.dataset.dirty !== '1') {
          liveWordlist.value = String(options.wordlist);
          liveWordlist.dataset.baseline = liveWordlist.value;
        }
      }).catch(() => {});
    }
  }
  if (!chosen.length) root.appendChild(node('p', 'muted tiny', 'Select tools to edit their prefix flags and wordlists before running.'));
}
function updateGuidedNote() {
  const chosen = [...document.querySelectorAll('#guided-groups input[type=checkbox]:checked')].map(input => input.value);
  const validation = chosen.filter(name => VALIDATOR_TOOLS.includes(name));
  const tech = chosen.filter(name => ['httpx', 'whatweb'].includes(name));
  const stageTools = chosen.filter(name => GUIDED_STAGE_TOOLS.has(name));
  const blocked = chosen.filter(name => { const tool = guidedReadiness(name); return tool.launch_command === 'run' && !tool.ready; });
  setText('guided-note', chosen.length
    ? chosen.length + ' selected: ' + chosen.join(', ') +
      (tech.length ? ' — technology fingerprints will appear in Technologies.' : ' — add httpx or whatweb for fingerprints.') +
      (!stageTools.length ? ' — httpx alone cannot feed url-params; add a crawler, whatweb, arjun or x8.' : '') +
      (validation.length ? ' Validation receives parameter URLs; xss-chrome also tests POST forms on any page URL.' : '') +
      (blocked.length ? ' — blocked or missing inputs: ' + blocked.join(', ') + ' (edit their fields below).' : '')
    : 'Select a discovery, crawl, technology or parameter tool. Nothing launches until you press Run.');
  renderGuidedOptions();
}
function renderValidatorTools() {
  const root = clear('validator-tools');
  if (!root) return;
  const rows = VALIDATOR_TOOLS.map(name => state.readiness.find(tool => tool.tool === name) || { tool: name, ready: false, reasons: ['not reported by daemon'] });
  for (const tool of rows) {
          const card = document.createElement('button');
      card.type = 'button';
      card.className = 'tool-card ' + (isLaunchable(tool) ? 'ready' : '');
      const top = node('span', 'tool-top');
      add(top, node('span', 'name', tool.tool), node('span', 'state', isLaunchable(tool) ? 'ready' : 'blocked'));
    add(card, top, node('span', 'cat', (tool.reasons || []).join('; ') || 'bounded candidate validation'));
    card.addEventListener('click', safely(() => openToolDialog(tool.tool)));
    root.appendChild(card);
  }
}
function panelHeader(title, subtitle, iconName, actions) {
  const head = node('div', 'panel-head');
  if (iconName) head.appendChild(icon(iconName));
  const copy = node('div', 't');
  add(copy, node('b', '', title), node('span', '', subtitle || ''));
  head.appendChild(copy);
  for (const item of actions || []) head.appendChild(item);
  return head;
}
function navAction(label, target, options = {}) {
  return action(label, () => go(target), options);
}
function alertCard(iconName, label, detail, fn) {
  const item = document.createElement('button');
  item.type = 'button';
  item.className = 'alert-card';
  const ico = node('span', 'ico');
  ico.appendChild(icon(iconName));
  const copy = node('span', 'copy');
  add(copy, node('b', '', label), node('span', '', detail));
  add(item, ico, copy);
  if (fn) item.addEventListener('click', safely(fn));
  return item;
}
function phaseKeyForStage(stage) {
  const id = text(stage.id);
  const tool = text(stage.tool);
  if (/^bucket-/.test(id) || tool === 'url-triage' || tool === 'url-params') return 'review';
  if (VALIDATOR_TOOLS.includes(tool) || tool === 'nuclei') return 'validate';
  if (CONTENT_TOOLS.includes(tool) || ['arjun', 'x8', 'paramspider', 'params'].includes(tool)) return 'enumerate';
  if (JS_TOOLS.includes(tool) || ['katana', 'gospider', 'hakrawler', 'deep-crawler', 'gau', 'waybackurls', 'waymore', 'urlfinder', 'amass', 'subfinder', 'dnsx', 'naabu', 'bbot'].includes(tool)) return 'discover';
  return 'map';
}
function isDoneStage(value) {
  return ['completed', 'complete', 'succeeded', 'done', 'skipped', 'empty'].includes(text(value).toLowerCase());
}
function isFailedStage(value) {
  return ['failed', 'blocked', 'error', 'killed', 'partial', 'quarantined', 'interrupted'].includes(text(value).toLowerCase());
}
function phaseStats(stages) {
  const review = currentReview().total;
  const stats = PHASES.map(phase => ({ ...phase, total: 0, done: 0, running: 0, failed: 0, queued: 0, manual: 0 }));
  for (const stage of stages || []) {
    const key = phaseKeyForStage(stage);
    const info = stats.find(item => item.key === key) || stats[1];
    const verdict = text(stage.state).toLowerCase();
    info.total += 1;
    if (isDoneStage(verdict)) info.done += 1;
    else if (verdict === 'running') info.running += 1;
    else if (isFailedStage(verdict)) info.failed += 1;
    else info.queued += 1;
  }
  stats.find(item => item.key === 'scope').manual = (state.status?.scope_rules || []).length;
  stats.find(item => item.key === 'review').manual = review;
  return stats;
}
function phaseClass(info) {
  if (info.key === 'scope') return state.status?.scope_enforced ? 'done' : 'queued';
  if (info.key === 'review' && info.manual) return 'active';
  if (info.key === 'review' && !info.total) return 'queued';
  if (!info.total) return 'queued';
  if (info.failed) return 'failed';
  if (info.running) return 'active';
  if (info.done === info.total) return 'done';
  if (info.done) return 'active';
  return 'queued';
}
function renderPhaseRail(container, stages) {
  if (!container) return;
  container.replaceChildren();
  for (const info of phaseStats(stages)) {
    const step = node('div', 'phase-step ' + phaseClass(info));
    const circle = node('div', 'phase-node');
    circle.appendChild(icon(info.icon));
    const copy = node('div', 'phase-copy');
    add(copy, node('b', '', info.label));
    let detail;
    if (info.key === 'scope') detail = info.manual ? info.manual + ' rule(s)' : 'no rules';
    else if (info.key === 'review') detail = (info.total ? info.done + '/' + info.total + ' stages' : '') + (info.manual ? (info.total ? ' · ' : '') + info.manual + ' prompts' : '');
    else detail = info.total ? info.done + '/' + info.total + ' stages' : 'not in run';
    add(copy, node('span', '', detail));
    add(step, circle, copy);
    container.appendChild(step);
  }
}
function renderMission() {
  const review = currentReview();
  const response = state.surface || {};
  const endpoints = response.endpoints || [];
  const params = parameterRows();
  const missing = state.readiness.filter(tool => !tool.ready);
  const warnings = state.status?.scope_warnings || [];
  const unverified = findingRows().filter(candidate => !candidate.verified).length;
  const alertRoot = clear('mission-alerts');
  if (alertRoot) {
    const alerts = [];
    if (review.total) alerts.push(alertCard('flag', review.total + ' manual review prompt(s)', 'Parameter buckets that need an operator, not automatic exploitation.', () => go('review')));
    if (missing.length) alerts.push(alertCard('alert', missing.length + ' tool(s) not ready', 'Exact blockers are listed in Tools & readiness.', () => go('tools')));
    if (warnings.length) alerts.push(alertCard('shield', warnings.length + ' scope warning(s)', 'Resolve scope ambiguity before launching more work.', () => go('scope')));
    if (unverified) alerts.push(alertCard('check-circle', unverified + ' unverified finding candidate(s)', 'Open the validator queue and inspect evidence.', () => go('validators')));
    if (!alerts.length) {
      const good = node('div', 'notice good');
      good.appendChild(icon('check-circle', 'icon-sm'));
      add(good, node('b', '', 'No immediate blockers.'), ' Readiness and scope are rechecked at launch.');
      good.style.gridColumn = '1 / -1';
      alertRoot.appendChild(good);
    } else {
      for (const item of alerts.slice(0, 3)) alertRoot.appendChild(item);
    }
  }
  setText('c-assets', state.status?.assets ?? response.total ?? '—');
  setText('c-assets-foot', (response.hosts || []).length + ' hosts in view');
  setText('c-endpoints', state.status?.endpoints ?? response.endpoints_total ?? endpoints.length);
  setText('c-endpoints-foot', endpoints.length + ' normalized in this view');
  setText('c-params', state.surface?.parameters_total ?? params.length);
  setText('c-params-foot', 'distinct names observed');
  setText('c-candidates', state.status?.candidates ?? state.candidates.length);
  setText('c-candidates-foot', unverified + ' finding candidates');
  setText('c-runs', state.runs.length);
  setText('c-runs-foot', state.runs.filter(run => ['running', 'queued'].includes(run.state)).length + ' active');
  setText('c-monitors', state.monitors.length + state.schedules.length);
  setText('c-monitors-foot', state.monitors.length + ' monitors · ' + state.schedules.length + ' schedules');

  const root = clear('mission-active');
  if (!root) return;
  const activeRun = state.runs.find(run => ['running', 'queued'].includes(run.state)) || state.runs[state.runs.length - 1];
  const progress = state.activeProgress;
  root.appendChild(panelHeader(
    activeRun ? 'Current operation' : 'Mission overview',
    activeRun ? 'Targeted workflow and its observed stage state.' : 'Nothing is running. Start from an archetype or a saved workflow.',
    'activity',
    [navAction(activeRun ? 'Open run' : 'Open workflows', activeRun ? 'runs/' + encodeURIComponent(activeRun.id) : 'workflows', { className: 'sm', icon: 'external' })]
  ));
  const body = node('div', 'panel-body');
  root.appendChild(body);
  if (!activeRun) {
    empty(body, 'No workflow run yet', 'The library loads archetypes and saved workflows; loading a workflow launches nothing.');
  } else {
    const head = node('div', 'run-head');
    const copy = node('div', 'copy');
    add(copy, node('div', 'eyebrow', 'OBSERVED STAGE STATE'), node('h1', '', activeRun.recipe || activeRun.kind || activeRun.name || activeRun.id));
    const meta = node('div', 'run-meta');
    add(meta, node('span', 'mono', activeRun.target || 'target not recorded'), node('span', 'dot'),
      tag(activeRun.state, statusTone(activeRun.state)),
      node('span', '', (progress?.stages_total ?? activeRun.node_count ?? 0) + ' stages'));
    copy.appendChild(meta);
    head.appendChild(copy);
    body.appendChild(head);
    if (progress) renderPhaseRail(body.appendChild(node('div', 'phase-rail')), progress.stages || []);
    else body.appendChild(node('div', 'notice amber', 'Stage progress has not been reported yet. Open the run for live refresh.'));
    if (progress && progress.stages?.length) {
      const list = node('div', 'mini-list section');
      const order = { running: 0, failed: 1, queued: 2 };
      const stages = progress.stages.slice().sort((left, right) => (order[left.state] ?? 3) - (order[right.state] ?? 3)).slice(0, 4);
      for (const stage of stages) {
        const item = node('div', 'mini-item');
        const dot = node('span', 'dot');
        if (stage.state === 'failed') dot.style.background = 'var(--red)';
        if (stage.state === 'running') dot.style.background = 'var(--accent)';
        const copy = node('div', 'copy');
        add(copy, node('b', '', stage.tool + ' · ' + stage.id), node('span', '', stage.state + ' · ' + (stage.input_count ?? 0) + ' in / ' + (stage.output_count ?? 0) + ' out'));
        add(item, dot, copy);
        list.appendChild(item);
      }
      body.appendChild(list);
    } else {
      const list = node('div', 'mini-list');
      const item = node('div', 'mini-item');
      add(item, node('span', 'dot'), node('div', 'copy', activeRun.state === 'completed' ? 'Run completed; open the board to inspect every observed stage.' : 'Waiting for the daemon to report stages.'));
      list.appendChild(item);
      body.appendChild(list);
    }
    const actions = node('div', 'inline-actions section');
    add(actions,
      navAction('Open run board', 'runs/' + encodeURIComponent(activeRun.id), { className: 'primary sm', icon: 'arrow-left' }),
      navAction('Jobs', 'jobs', { className: 'sm' }));
    body.appendChild(actions);
  }

  const attention = clear('mission-attention');
  if (attention) {
    attention.appendChild(panelHeader('Needs attention', 'Items that are waiting on a human or a missing dependency.', 'flag', [navAction('Open review', 'review', { className: 'sm' })]));
    const body = node('div', 'panel-body');
    attention.appendChild(body);
    const items = [];
    for (const row of review.rows.slice(0, 4)) items.push([row.label, row.url, () => openEndpoint(row.url)]);
    for (const tool of missing.slice(0, 3)) items.push(['Tool not ready', tool.tool + ' · ' + (tool.reasons || []).join('; '), () => go('tools')]);
    for (const schedule of state.schedules.filter(item => item.last_state === 'failed').slice(0, 2)) items.push(['Schedule failed', schedule.name || schedule.id, () => go('schedules')]);
    if (!items.length) empty(body, 'Nothing waiting', 'Review prompts, failed schedules and missing tools appear here.');
    else {
      const list = node('div', 'mini-list');
      for (const [label, detail, fn] of items) {
        const item = document.createElement('button');
        item.type = 'button';
        item.className = 'entity-row';
        const top = node('div', 'row-top');
        add(top, node('span', 'path', label), tag('waiting', 'amber'));
        const meta = node('div', 'meta');
        meta.appendChild(node('span', '', detail));
        add(item, top, meta);
        item.addEventListener('click', safely(fn));
        list.appendChild(item);
      }
      body.appendChild(list);
    }
  }

  fill('mission-recent', state.candidates.slice().sort((left, right) => (right.index || 0) - (left.index || 0)).slice(0, 6), (row, candidate) => {
    cell(row, candidateDisplay(candidate), 'mono');
    cell(row, candidate.kind || 'candidate', 'muted');
    cell(row, candidate.tool || '—', 'muted');
    const scope = cell(row, '', '');
    scope.appendChild(tag(state.status?.scope_enforced ? 'in scope' : 'check scope', state.status?.scope_enforced ? 'green' : 'amber'));
    button(row, 'Open', () => openCandidate(candidate));
  }, 'No normalized candidates yet.');
  setText('mission-recent-note', state.candidates.length + ' normalized candidate(s) · newest first. Parameter names and URLs are observations, not findings.');

  const coverageRoot = clear('mission-coverage');
  if (coverageRoot) {
    if (!state.coverage) {
      const box = node('div', 'notice');
      box.appendChild(icon('check-circle', 'icon-sm'));
      add(box, 'Coverage has not been loaded for this view.');
      coverageRoot.appendChild(box);
      coverageRoot.appendChild(navAction('Load coverage', 'coverage', { className: 'sm', icon: 'refresh' }));
    } else {
      const list = node('div', 'mini-list');
      for (const row of (state.coverage.categories || []).slice(0, 6)) {
        const item = node('div', 'mini-item');
        const copy = node('div', 'copy');
        add(copy, node('b', '', row.title || row.label), node('span', '', '#' + row.number + ' · ' + row.severity));
        add(item, tag(row.status || 'not-run', statusTone(row.status)), copy);
        list.appendChild(item);
      }
      coverageRoot.appendChild(list);
    }
  }
  const scheduleRoot = clear('mission-schedules');
  if (scheduleRoot) {
    const rows = state.schedules.slice(0, 3).map(item => [item.name || item.id, 'schedule · ' + item.interval + 's · ' + (item.state || 'unknown')]);
    const monitors = state.monitors.slice(0, 2).map(item => [item.tool + ' → ' + item.target, 'monitor · ' + item.interval + 's']);
    if (!rows.length && !monitors.length) empty(scheduleRoot, 'No recurring work', 'Schedules and monitors are scoped to the selected daemon.');
    else {
      const list = node('div', 'mini-list');
      for (const [label, detail] of rows.concat(monitors)) {
        const item = node('div', 'mini-item');
        const copy = node('div', 'copy');
        add(copy, node('b', '', label), node('span', '', detail));
        add(item, node('span', 'dot'), copy);
        list.appendChild(item);
      }
      scheduleRoot.appendChild(list);
    }
  }
}
function renderScope() {
  const status = state.status;
  const warnings = status?.scope_warnings || [];
  setText('scope-state', status ? (status.scope_enforced ? 'ENFORCED' : 'NOT ENFORCED') : 'NO SESSION');
  if ($('scope-state')) $('scope-state').className = 'tag ' + (status?.scope_enforced ? 'green' : status ? 'amber' : '');
  const summary = clear('scope-summary');
  if (summary) {
    metric(summary, 'Enforcement', status?.scope_enforced ? 'ON' : 'OFF', 'daemon checked', status?.scope_enforced ? 'ok' : 'warn');
    metric(summary, 'Execution', status?.native_mode ? 'native' : 'metered', 'tool mode');
    metric(summary, 'Paused', status?.paused ? 'yes' : 'no', 'new launches', status?.paused ? 'warn' : 'ok');
    metric(summary, 'Candidates', status?.candidates ?? state.candidates.length, 'observed');
    metric(summary, 'Warnings', warnings.length, 'scope notices', warnings.length ? 'warn' : 'muted');
  }
  fill('scope-rules', status?.scope_rules || [], (row, value) => {
    cell(row, (status.scope_rules || []).indexOf(value) + 1, 'muted');
    cell(row, value, 'mono');
  }, 'No scope rules reported for this daemon.');
  const warningRoot = clear('scope-warnings');
  if (warningRoot) {
    if (!warnings.length) {
      const box = node('div', 'notice good');
      box.appendChild(icon('check-circle', 'icon-sm'));
      add(box, 'No scope warnings reported. Scope is still enforced on every launch.');
      warningRoot.appendChild(box);
    } else {
      const list = node('div', 'mini-list');
      for (const warning of warnings) {
        const item = node('div', 'mini-item');
        const copy = node('div', 'copy');
        add(copy, node('b', '', 'Scope warning'), node('span', '', warning));
        add(item, node('span', 'dot'), copy);
        list.appendChild(item);
      }
      warningRoot.appendChild(list);
    }
  }
  setText('scope-note', status?.scope_enforced
    ? 'Scope is read from the selected daemon. The browser cannot add, remove or bypass scope rules.'
    : 'This daemon does not report enforcement. Confirm scope before launching anything.');
  fill('workspace-list', state.workspaces, (row, profile) => {
    const storage = profile.storage || null;
    const last = storage?.last_scan || null;
    cell(row, profile.name + (profile.kind === 'target' ? '  [target]' : ''), 'mono');
    const stateCell = document.createElement('td');
    stateCell.appendChild(tag(profile.state || 'unknown', statusTone(profile.state)));
    if (profile.selected) stateCell.appendChild(tag('selected', 'green'));
    row.appendChild(stateCell);
    cell(row, profile.workflow || last?.workflow || '—', 'muted');
    cell(row, profile.jobs ?? storage?.jobs ?? '—', 'muted');
    cell(row, profile.candidates ?? storage?.candidates ?? '—', 'muted');
    const dbCell = cell(row, '', 'mono tiny');
    if (storage) {
      dbCell.appendChild(node('div', '', storage.candidates_db || '—'));
      dbCell.appendChild(node('div', 'muted', storage.results_db || '—'));
      if (last) {
        dbCell.appendChild(node('div', 'muted', 'last: ' + (last.workflow || 'scan') + ' ' + (last.state || '') + ' ' + timeValue(last.submitted_at)));
      }
      dbCell.title = storage.directory || '';
    } else {
      dbCell.textContent = '—';
    }
    const actions = document.createElement('td');
    actions.className = 'actions';
    actions.appendChild(action(profile.selected ? 'Current' : 'Use', () => switchWorkspace(profile.name), { className: 'sm', disabled: profile.selected || profile.state === 'busy' }));
    row.appendChild(actions);
  }, 'No targets or workspaces yet. Create a target to scan into its own folder.');
  const limits = clear('scope-limits');
  if (limits) {
    const values = status?.limits || {
      parallel: status?.parallel, host_parallel: status?.host_parallel
    };
    metric(limits, 'Parallel jobs', values.parallel ?? '—', 'daemon limit');
    metric(limits, 'Per host', values.host_parallel ?? '—', 'daemon limit');
    if ($('scope-parallel') && document.activeElement !== $('scope-parallel')) setValue('scope-parallel', values.parallel ?? '');
    if ($('scope-host-parallel') && document.activeElement !== $('scope-host-parallel')) setValue('scope-host-parallel', values.host_parallel ?? '');
  }
  const readiness = clear('scope-readiness');
  if (readiness) {
    const ready = state.readiness.filter(tool => tool.ready).length;
    const blocked = state.readiness.length - ready;
    if (!state.readiness.length) readiness.appendChild(node('div', 'notice', 'Readiness is loading or unavailable.'));
    else {
      const line = node('div', 'metrics-strip');
      metric(line, 'Ready', ready, 'of ' + state.readiness.length + ' tools', 'ok');
      metric(line, 'Blocked', blocked, 'exact reasons in Tools', blocked ? 'warn' : 'muted');
      readiness.appendChild(line);
      const list = node('div', 'mini-list section');
      for (const tool of state.readiness.filter(item => !item.ready).slice(0, 6)) {
        const item = node('div', 'mini-item');
        const copy = node('div', 'copy');
        add(copy, node('b', '', tool.tool), node('span', '', (tool.reasons || []).join('; ') || 'not ready'));
        add(item, node('span', 'dot'), copy);
        list.appendChild(item);
      }
      if (blocked) readiness.appendChild(list);
    }
  }
}
function renderActivity() {
  fill('events', state.events.slice().reverse(), (row, event) => {
    cell(row, event.seq ?? '—', 'muted');
    const kind = event.kind || 'event';
    const meterNotice = kind === 'request_meter_error' || kind === 'request_meter_client_error';
    cell(row, meterNotice ? (event.category || kind) : kind);
    const detail = { ...event };
    delete detail.seq;
    delete detail.time;
    delete detail.kind;
    if (meterNotice) {
      const summary = (event.error || event.category || 'request error')
        + (event.detail ? ': ' + event.detail : '')
        + (event.stage ? ' [' + event.stage + ']' : '');
      cell(row, summary.slice(0, 600), 'muted mono');
    } else {
      cell(row, JSON.stringify(detail).slice(0, 600), 'muted mono');
    }
    cell(row, timeValue(event.time), 'muted nowrap');
  }, 'No events yet.');
  setText('activity-events-note', state.events.length + ' event(s), newest first. Output lines keep a rolling tail; lifecycle and drop events are retained; values are redacted by the daemon.');
  fill('audit', state.audit.slice().reverse(), (row, item) => {
    cell(row, timeValue(item.time), 'muted nowrap');
    cell(row, item.action || item.kind || 'action');
    cell(row, item.result ?? (item.ok === false ? 'failed' : 'ok'), item.ok === false ? 'bad' : 'ok');
  }, 'No audit entries.');
  setText('activity-audit-note', state.audit.length + ' action receipt(s). Paths and results are resolved by the daemon.');
  setText('drawer-meta', 'Session activity');
  renderDrawerActivity();
}
function surfaceFreshness(data) {
  if (!data || data.generated_at == null) {
    return data?.building
      ? 'Building the surface snapshot now. Rows appear automatically when the walk finishes.'
      : 'No surface snapshot yet. Refresh to start one.';
  }
  const built = timeValue(data.generated_at);
  const age = Math.max(0, Math.round(Number(data.age || 0)));
  const wait = Math.max(0, Math.ceil(Number(data.expires_in || 0)));
  if (data.building) return 'Rebuilding now · showing the ' + built + ' snapshot (' + age + 's old). Fresh rows follow automatically.';
  if (data.stale) return 'Stale (' + age + 's old) · last build ' + built + ' · rebuild due in ' + wait + 's.';
  return 'Live · built ' + built + ' (' + age + 's ago) · next build in ' + wait + 's.';
}
function renderSurface() {
  const data = state.surface || {};
  const hosts = data.hosts || [], endpoints = data.endpoints || [], technologies = data.technologies || [];
  setText('surface-note', (data.total ?? hosts.length) + ' hosts · ' + (data.endpoints_total ?? endpoints.length) + ' endpoint edges · ' +
    (data.technologies_total ?? technologies.length) + ' fingerprints' +
    ((data.truncated || data.endpoints_truncated || data.technologies_truncated) ? ' · truncated' : '') +
    ' · candidate relationships only.');
  setText('surface-fresh', surfaceFreshness(data));
  setText('surface-tag', data.truncated ? 'TRUNCATED VIEW' : 'OBSERVED SURFACE');
  const summary = clear('asset-summary');
  if (summary) {
    metric(summary, 'Hosts', data.total ?? hosts.length, 'observed');
    metric(summary, 'Endpoints', data.endpoints_total ?? endpoints.length, 'normalized');
    metric(summary, 'Technologies', data.technologies_total ?? technologies.length, 'fingerprints');
    metric(summary, 'Candidates', state.status?.candidates ?? state.candidates.length, 'all kinds');
    metric(summary, 'In scope', state.status?.scope_enforced ? 'yes' : 'check', 'daemon rule', state.status?.scope_enforced ? 'ok' : 'warn');
  }
  fill('surface-rows', hosts, (row, item) => {
    cell(row, item.host, 'mono');
    cell(row, item.priority || '—', item.priority ? 'warn' : 'muted');
    cell(row, item.assets ?? 0);
    cell(row, item.services ?? 0);
    cell(row, item.endpoints ?? 0);
    cell(row, item.findings ?? 0, item.findings ? 'warn' : 'muted');
    cell(row, (item.parameters || []).join(', '), 'muted');
    techCell(row, item.technologies);
    cell(row, (item.asn || []).join(' · '), 'muted');
    cell(row, (item.waf || []).join(' · '), 'muted');
    cell(row, (item.samples || []).join('  '), 'muted mono');
  }, 'No observed hosts.');
  fill('surface-endpoints', endpoints, (row, item) => {
    const urlCell = cell(row, item.url, 'mono');
    urlCell.title = item.url;
    cell(row, item.host, 'muted');
    cell(row, (item.params || []).join(', '), 'muted');
    techCell(row, item.technologies);
  }, 'No normalized endpoints.');
  fill('tech-rows', groupTechnologies(technologies), (row, item) => {
    cell(row, item.host, 'mono');
    const techStatus = Number(item.status);
    if (liveStatus(techStatus)) {
      const statusCell = cell(row, '');
      statusCell.appendChild(statusTag(techStatus));
    } else cell(row, '—', 'muted');
    const urlCell = cell(row, item.urls.join('  '), 'muted mono');
    urlCell.title = item.urls.join('\n');
    techCell(row, item.technologies);
    cell(row, item.technologies.length);
    cell(row, item.sources.join(' · '), 'muted');
    lookupGroupCell(row, item.technologies, 'cve');
    lookupGroupCell(row, item.technologies, 'exploit');
  }, 'No technology fingerprints.');
}
function renderTechnologies() {
  const data = state.surface || {};
  const rows = data.technologies || [];
  const summary = clear('tech-summary');
  if (summary) {
    metric(summary, 'Fingerprints', data.technologies_total ?? rows.length, 'observed');
    metric(summary, 'Hosts', new Set(rows.map(item => item.host)).size, 'with technology');
    metric(summary, 'Versions', rows.filter(item => item.version).length, 'version known');
  }
  setText('tech-note', (data.technologies_total ?? rows.length) + ' fingerprint(s) grouped into one row per host/subdomain with the full stack. Detected versions are observations; confirm the affected version range before using a CVE or exploit search.');
  renderSurface();
}
function technologySearchValue(item) {
  return [text(item?.name), text(item?.version), text(item?.source)].filter(Boolean).join(' ').toLowerCase();
}
function technologyMatches(row, needle) {
  if (!needle) return true;
  return (row?.technologies || []).some(item => technologySearchValue(item).includes(needle));
}
function fillTechnologyOptions(id, rows) {
  const root = $(id);
  if (!root) return;
  const names = [...new Set((rows || []).flatMap(row => (row.technologies || [])
    .map(item => text(item.name).trim()).filter(Boolean)))].sort((left, right) => left.localeCompare(right));
  root.replaceChildren();
  for (const name of names) {
    const option = document.createElement('option');
    option.value = name;
    root.appendChild(option);
  }
}
function technologyCell(row) {
  const cell = document.createElement('td');
  cell.className = 'muted tech-tags';
  const technologies = row.technologies || [];
  if (!technologies.length) {
    cell.textContent = '—';
    return cell;
  }
  cell.title = techText(technologies);
  for (const item of technologies) {
    cell.appendChild(tag(text(item.name) + (item.version ? ' ' + text(item.version) : ''), 'blue'));
  }
  return cell;
}
function openSubdomains(domain, technology) {
  const params = new URLSearchParams();
  if (domain) params.set('domain', domain);
  if (technology) params.set('tech', technology);
  go('subdomains' + (params.toString() ? '?' + params.toString() : ''));
}
function openDomains(domain, technology) {
  const params = new URLSearchParams();
  if (domain) params.set('domain', domain);
  if (technology) params.set('tech', technology);
  go('domains' + (params.toString() ? '?' + params.toString() : ''));
}
function renderOpenPorts() {
  const data = state.surface || {};
  const all = Array.isArray(data.open_ports) ? data.open_ports : [];
  const query = text($('open-ports-search')?.value).trim().toLowerCase();
  const rows = all.filter(item => {
    if (!query) return true;
    return [item.host, item.ip, item.port, item.protocol, item.state, item.service, item.version]
      .map(text).join(' ').toLowerCase().includes(query);
  });
  const summary = clear('open-ports-summary');
  if (summary) {
    metric(summary, 'Open ports', data.open_ports_total ?? all.length, 'Naabu');
    metric(summary, 'Hosts', new Set(all.map(item => text(item.host))).size, 'with open ports');
    metric(summary, 'Services', all.filter(item => text(item.service).trim()).length, 'named');
  }
  fill('open-ports-rows', rows, (row, item) => {
    cell(row, item.host, 'mono');
    cell(row, item.port, 'mono');
    cell(row, item.protocol || 'tcp', 'muted');
    cell(row, item.state || 'open', 'muted');
    cell(row, item.service || '—', 'muted');
    cell(row, item.version || '—', 'muted');
    cell(row, timeValue(item.first_seen), 'muted nowrap');
    cell(row, timeValue(item.last_seen), 'muted nowrap');
  }, query ? 'No open ports match this filter.' : 'No Naabu open-port observations yet.');
  setTag('open-ports-tag', data.open_ports_truncated ? 'TRUNCATED VIEW' : 'NAABU OBSERVATIONS', data.open_ports_truncated ? 'amber' : '');
  setText('open-ports-note', rows.length + ' of ' + (data.open_ports_total ?? all.length) + ' open port row(s)'
    + (query ? ' · filter “' + $('open-ports-search').value.trim() + '”' : '')
    + (data.open_ports_truncated ? ' · truncated by the daemon' : ''));
  syncClearButtons();
}
function renderDomains() {
  const data = state.surface || {};
  const all = Array.isArray(data.domains) ? data.domains : [];
  const query = text($('domain-search')?.value).trim().toLowerCase();
  const technology = text($('domain-tech')?.value).trim().toLowerCase();
  fillTechnologyOptions('domain-tech-options', all);
  const rows = all.filter(row => (!query || text(row.domain).toLowerCase().includes(query)) && technologyMatches(row, technology));
  const summary = clear('domain-summary');
  if (summary) {
    metric(summary, 'Domains', data.domains_total ?? all.length, 'registrable');
    metric(summary, 'Subdomains', data.subdomains_total ?? (data.subdomains || []).length, 'strict children');
    metric(summary, 'With technology', all.filter(row => (row.technologies || []).length).length, 'fingerprinted');
    metric(summary, 'Endpoints', all.reduce((count, row) => count + Number(row.endpoints || 0), 0), 'observed');
  }
  fill('domain-rows', rows, (row, item) => {
    const domain = cell(row, item.domain, 'mono');
    if (!item.apex) {
      domain.appendChild(document.createTextNode('\u00a0'));
      domain.appendChild(tag('no apex', 'muted'));
    }
    cell(row, item.host_count ?? 0);
    cell(row, item.subdomains ?? 0);
    cell(row, item.assets ?? 0);
    cell(row, item.services ?? 0);
    cell(row, item.endpoints ?? 0);
    row.appendChild(technologyCell(item));
    const scope = cell(row, '');
    scope.appendChild(tag(state.status?.scope_enforced ? 'in scope' : 'check scope', state.status?.scope_enforced ? 'green' : 'amber'));
    const actions = cell(row, '');
    actions.appendChild(action('Subdomains', () => openSubdomains(item.domain, technology), { className: 'sm' }));
  }, all.length ? 'No domains match this filter.' : 'No domains observed in this surface. Run passive DNS or subdomain discovery first.');
  setTag('domain-tag', data.domains_truncated ? 'TRUNCATED VIEW' : 'OBSERVED DOMAINS', data.domains_truncated ? 'amber' : '');
  setText('domain-note', rows.length + ' of ' + (data.domains_total ?? all.length) + ' domain(s) · '
    + (technology ? 'technology contains “' + $('domain-tech').value.trim() + '”' : 'all technologies')
    + (data.domains_truncated ? ' · truncated by the daemon' : ''));
  syncClearButtons();
}
function renderSubdomains() {
  const data = state.surface || {};
  const all = Array.isArray(data.subdomains) ? data.subdomains : [];
  const query = text($('subdomain-search')?.value).trim().toLowerCase();
  const technology = text($('subdomain-tech')?.value).trim().toLowerCase();
  const statusFilter = text($('subdomain-status')?.value).trim().toLowerCase();
  fillTechnologyOptions('subdomain-tech-options', all);
  const isLive = item => item.live === true || liveStatus(item.status);
  const matchesStatus = item => {
    if (!statusFilter) return true;
    if (!isLive(item)) return false;
    return statusFilter === 'live' || String(Number(item.status)).charAt(0) === statusFilter;
  };
  const rows = all.filter(row => (!query || text(row.host).toLowerCase().includes(query)
    || text(row.domain).toLowerCase().includes(query)) && technologyMatches(row, technology) && matchesStatus(row))
    .slice()
    .sort((left, right) => (isLive(left) === isLive(right) ? 0 : isLive(left) ? -1 : 1)
      || (Number(left.status) || 0) - (Number(right.status) || 0)
      || text(left.host).localeCompare(text(right.host)));
  const summary = clear('subdomain-summary');
  if (summary) {
    const countClass = prefix => all.filter(row => isLive(row) && String(Number(row.status)).charAt(0) === prefix).length;
    metric(summary, 'Subdomains', data.subdomains_total ?? all.length, 'strict children');
    metric(summary, 'Live', data.subdomains_live ?? all.filter(isLive).length, 'probe or crawl');
    metric(summary, '2xx', data.subdomain_status_counts?.['2'] ?? countClass('2'), 'success');
    metric(summary, '3xx', data.subdomain_status_counts?.['3'] ?? countClass('3'), 'redirect');
    metric(summary, '4xx', data.subdomain_status_counts?.['4'] ?? countClass('4'), 'client error');
    metric(summary, '5xx', data.subdomain_status_counts?.['5'] ?? countClass('5'), 'server error');
  }
  fill('subdomain-rows', rows, (row, item) => {
    cell(row, item.host, 'mono');
    cell(row, item.domain, 'muted mono');
    const code = Number(item.status);
    if (liveStatus(code)) {
      const statusCell = cell(row, '');
      statusCell.appendChild(statusTag(code));
    } else if (item.live) {
      const statusCell = cell(row, '');
      statusCell.appendChild(tag('LIVE', 'green'));
      const note = node('span', 'muted tiny', ' status not recorded');
      note.title = 'The crawler fetched this host, but no HTTP probe code was recorded.';
      statusCell.appendChild(note);
    } else cell(row, '—', 'muted');
    cell(row, item.assets ?? 0);
    cell(row, item.services ?? 0);
    cell(row, item.endpoints ?? 0);
    cell(row, item.findings ?? 0, item.findings ? 'warn' : 'muted');
    row.appendChild(technologyCell(item));
    cell(row, [...(item.asn || []), ...(item.waf || [])].slice(0, 4).join(' · ') || '—', 'muted');
    const actions = cell(row, '');
    actions.appendChild(action('Parent domain', () => openDomains(item.domain, technology), { className: 'sm' }));
  }, all.length ? 'No subdomains match this filter.'
    : data.subdomains_hidden ? 'No live subdomains (HTTP 200-500). ' + data.subdomains_hidden + ' dead host(s) are stored and hidden; purge them from Database.'
    : data.building ? 'Building the surface inventory…'
      : 'No strict child hosts observed. The apex domain belongs in Domains.');
  setTag('subdomain-tag', data.subdomains_truncated ? 'TRUNCATED VIEW' : 'OBSERVED SUBDOMAINS', data.subdomains_truncated ? 'amber' : '');
  setText('subdomain-note', rows.length + ' of ' + (data.subdomains_matched ?? data.subdomains_total ?? all.length) + ' matching subdomain(s) · '
    + (data.subdomains_total ?? all.length) + ' total · '
    + (data.subdomains_live ?? all.filter(isLive).length) + ' live with HTTP evidence · '
    + (data.subdomains_hidden ? data.subdomains_hidden + ' dead hidden · ' : '')
    + all.filter(row => (row.technologies || []).length).length + ' with technology · '
    + (technology ? 'technology contains “' + $('subdomain-tech').value.trim() + '”' : 'all technologies')
    + (data.subdomains_truncated ? ' · truncated by the daemon' : '')
    + (data.building ? ' · building inventory…' : ''));
  syncClearButtons();
}
async function loadDatabase() {
  state.db = await get('/api/db');
  renderDatabase();
  await loadResultSessions().catch(() => {});
}
async function loadResultSessions() {
  const data = await get('/api/results-sessions');
  state.sessions = Array.isArray(data.sessions) ? data.sessions : [];
  const select = $('sessions-select');
  if (!select) return;
  const previous = select.value;
  select.replaceChildren();
  for (const session of state.sessions) {
    const counts = session.counts || {};
    const option = document.createElement('option');
    option.value = session.path;
    option.textContent = session.name + ' · ' + (counts.candidates ?? '?') + ' candidates · '
      + (sizeLabel(session.bytes) || '0 B') + (session.current ? ' · live' : '');
    select.appendChild(option);
  }
  if (!state.sessions.length) {
    const option = document.createElement('option');
    option.value = '';
    option.textContent = data.error || 'No archives yet';
    select.appendChild(option);
  } else if (previous) {
    select.value = previous;
  }
  setText('sessions-note', (data.root || '') + ' — ' + state.sessions.length + ' archive(s)');
  await loadSessionDetail().catch(() => {});
}
async function loadSessionDetail() {
  const file = $('sessions-select')?.value;
  const body = $('sessions-rows');
  if (!body) return;
  if (!file) {
    clear('sessions-rows');
    setText('sessions-detail', 'Choose an archive to read its candidates.');
    return;
  }
  const data = await get('/api/results-session?limit=50&file=' + encodeURIComponent(file));
  fill('sessions-rows', data.rows || [], (row, item) => {
    cell(row, text(item.tool) || '—', 'mono');
    cell(row, text(item.kind) || '—', 'muted mono');
    cell(row, item.value);
  }, 'This archive holds no candidates.');
  setText('sessions-detail', data.total + ' candidate(s) in ' + data.path + ' (showing '
    + (data.rows || []).length + ')');
}
function renderDatabase() {
  const data = state.db;
  const candidates = data?.candidates || {};
  const summary = clear('database-summary');
  if (summary) {
    metric(summary, 'Candidates', candidates.total ?? 0, 'rows in the log');
    metric(summary, 'On disk', sizeLabel(candidates.bytes) || '—', candidates.backend || 'sqlite');
    metric(summary, 'Assets', data?.surface?.assets ?? 0, 'host values');
    metric(summary, 'Endpoints', data?.surface?.endpoints ?? 0, 'surface URLs');
    metric(summary, 'Archive', data?.archive?.enabled ? text(data.archive.state || 'waiting') : 'off',
      data?.archive?.saves ? data.archive.saves + ' save(s)' : 'not running');
  }
  const kinds = Object.entries(data?.kinds || {}).sort((left, right) => right[1] - left[1]);
  fill('database-rows', kinds, (row, [kind, count]) => {
    cell(row, text(kind).toUpperCase(), 'muted mono');
    cell(row, count);
  }, data ? 'No candidates stored.' : 'Load the workspace to inspect its database.');
  setText('database-note', candidates.path || 'No candidate log loaded.');
  const auto = clear('database-auto-prune');
  if (auto) {
    const last = data?.auto_prune;
    if (last) {
      kvRow(auto, 'Last automatic prune', new Date(last.time * 1000).toLocaleString());
      kvRow(auto, 'Rows removed', Number(last.removed || 0).toLocaleString());
      kvRow(auto, 'Covered hosts', last.covered_hosts == null
        ? '—' : Number(last.covered_hosts).toLocaleString());
    } else {
      kvRow(auto, 'Last automatic prune', data ? 'none recorded' : '—');
    }
  }
  const archive = clear('database-archive');
  if (archive) {
    kvRow(archive, 'Path', data?.archive?.path || 'disabled');
    kvRow(archive, 'State', data?.archive?.state || 'disabled');
    kvRow(archive, 'Size', sizeLabel(data?.archive?.bytes) || '—');
    kvRow(archive, 'Candidates', data?.archive?.candidates ?? 0);
    kvRow(archive, 'Saves', data?.archive?.saves ?? 0);
    kvRow(archive, 'Last saved', data?.archive?.last_saved ? new Date(data.archive.last_saved * 1000).toLocaleTimeString() : '—');
    if (data?.archive?.error) kvRow(archive, 'Last error', data.archive.error);
  }
}
function kvRow(parent, label, value) {
  const row = document.createElement('div');
  add(row, node('span', '', label), node('b', '', value));
  parent.appendChild(row);
}

function renderOsint() {
  const data = state.osint;
  const all = Array.isArray(data?.records) ? data.records : [];
  const kind = $('osint-kind')?.value || '';
  const query = text($('osint-search')?.value).trim().toLowerCase();
  const rows = all.filter(row => (!kind || row.kind === kind)
    && (!query || text(row.value).toLowerCase().includes(query)
      || (row.hosts || []).some(host => text(host).toLowerCase().includes(query))));
  const totals = data?.totals || {};
  metrics('osint-summary', [
    { label: 'Detail records', value: data?.records_total ?? 0, foot: 'unique values' },
    { label: 'Emails', value: totals.email || 0, foot: 'addresses' },
    { label: 'Phones', value: totals.phone || 0, foot: 'numbers' },
    { label: 'Addresses', value: totals.address || 0, foot: 'postal' },
    { label: 'Pages crawled', value: data?.pages || 0, foot: (data?.errors || 0) + ' error(s)' },
    { label: 'Queued', value: data?.queued || 0, foot: (data?.hosts || 0) + ' host(s)' }
  ]);
  setText('osint-note', data
    ? rows.length + ' of ' + (data.matched ?? data.records_total ?? all.length) + ' matching detail(s) · '
      + (data.records_total ?? all.length) + ' total · ' + (data.pages || 0) + ' page(s) crawled'
      + (data.truncated ? ' · view truncated' : '')
    : 'Load the workspace to read OSINT details.');
  setTag('osint-state', data ? (data.running ? 'CRAWLING' : text(data.state).toUpperCase()) : 'IDLE', data?.running ? 'green' : '');
  setTag('osint-crawl-state', data ? (data.running ? 'active' : data.auto ? 'waiting' : 'paused') : 'idle',
    data?.running ? 'green' : 'amber');
  setText('osint-crawl-note', data
    ? (data.auto ? 'Starts automatically after successful recon jobs.' : 'Automatic feeding is off until you start it.')
    : 'The crawler is idle until recon produces in-scope pages.');
  const status = clear('osint-status');
  if (status) {
    kvRow(status, 'Crawler', data ? data.state : 'idle');
    kvRow(status, 'Auto-feed', data?.auto ? 'enabled' : 'disabled');
    kvRow(status, 'Last page', data?.last_url ? pathOf(data.last_url) : '—');
    kvRow(status, 'Last page at', timeValue(data?.last_page_at));
    kvRow(status, 'Errors', data?.errors || 0);
    kvRow(status, 'Dropped', data?.dropped || 0);
    kvRow(status, 'Page cap', data?.limits?.max_pages ?? '—');
    kvRow(status, 'Per-host cap', data?.limits?.per_host_pages ?? '—');
    if (data?.last_error) kvRow(status, 'Last error', data.last_error);
  }
  fill('osint-records', rows, (row, item) => {
    cell(row, text(item.kind).toUpperCase(), 'muted');
    cell(row, item.value, 'wrap mono');
    cell(row, (item.hosts || []).join(' · ') || item.host || '—', 'muted');
    const sourceCell = document.createElement('td');
    const source = item.sources?.[0]?.url || '';
    if (source) {
      const link = document.createElement('a');
      link.href = source;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.textContent = pathOf(source);
      link.title = source;
      sourceCell.appendChild(link);
    } else sourceCell.textContent = '—';
    row.appendChild(sourceCell);
    cell(row, item.count || 0);
    cell(row, timeValue(item.last_seen), 'muted');
    button(row, 'Copy', () => copyText(item.value));
  }, data ? (all.length ? 'No OSINT details match this filter.' : 'No details extracted yet. Start the crawler or run recon to feed it.') : 'OSINT data has not loaded.');
  const hosts = new Map();
  for (const item of all) {
    const names = (item.hosts && item.hosts.length) ? item.hosts : [item.host];
    for (const host of names) {
      if (!host) continue;
      const entry = hosts.get(host) || { host, count: 0, kinds: new Set() };
      entry.count += 1;
      entry.kinds.add(item.kind);
      hosts.set(host, entry);
    }
  }
  const ranked = Array.isArray(data?.top_hosts) && data.top_hosts.length
    ? data.top_hosts
    : [...hosts.values()].sort((left, right) => right.count - left.count || left.host.localeCompare(right.host));
  fill('osint-hosts', ranked.slice(0, 25), (row, item) => {
    cell(row, item.host, 'mono');
    cell(row, item.count);
    cell(row, [...item.kinds].sort().join(', '), 'muted');
  }, 'No host-level details yet.');
  if (data?.warning && $('osint-footnote-text')) setText('osint-footnote-text', data.warning);
}
let trackingRowsKey = '';
function renderTracking() {
  const data = state.tracking;
  const groups = Array.isArray(data?.groups) ? data.groups : [];
  const query = text($('tracking-search')?.value).trim().toLowerCase();
  const rows = groups.filter(row => !query || text(row.id).toLowerCase().includes(query)
    || (row.hosts || []).some(host => text(host).toLowerCase().includes(query)));
  metrics('tracking-summary', [
    { label: 'Tracking IDs', value: data?.total ?? 0, foot: 'matching this view' },
    { label: 'Shared IDs', value: data?.shared ?? 0, foot: 'on more than one host' },
    { label: 'Hosts', value: data?.hosts ?? 0, foot: 'with a known ID' }
  ]);
  setText('tracking-note', data
    ? (data.truncated ? 'Showing the first 200 IDs.' : 'Grouped from local candidate records.')
    : 'Load the workspace to read tracking IDs.');
  const emptyText = data
    ? (groups.length ? 'No tracking ID matches this filter.' : 'No page has a known tracking ID yet. Run tracking-relations on discovered pages.')
    : 'Tracking IDs have not loaded.';
  // The view refreshes on a timer. Rebuild only when the rows change, so a
  // row stays in place under the pointer and keeps its selection.
  const key = JSON.stringify([rows, emptyText]);
  if (key !== trackingRowsKey) {
    trackingRowsKey = key;
    fill('tracking-rows', rows, (row, item) => {
      row.classList.add('pickable');
      row.dataset.id = item.id;
      cell(row, item.id, 'mono wrap');
      cell(row, (item.hosts || []).join(' · ') || '—', 'muted');
      cell(row, item.page_count || 0);
      button(row, 'Copy', () => copyText(item.id));
    }, emptyText);
  }
  for (const row of $('tracking-rows').children) {
    row.classList.toggle('picked', row.dataset.id === state.trackingSelected);
  }
  renderTrackingDetail(rows);
}
function renderTrackingDetail(rows) {
  const selected = rows.find(row => row.id === state.trackingSelected);
  if (!selected) {
    state.trackingSelected = '';
    setText('tracking-detail-note', 'Select a row above to see its pages.');
    fill('tracking-pages', [], null, 'No ID selected.');
    return;
  }
  const listed = (selected.pages || []).length;
  setText('tracking-detail-note', selected.id + ' · ' + (selected.page_count || 0)
    + ' page(s) on ' + (selected.host_count || 0) + ' host(s)'
    + (listed < (selected.page_count || 0) ? ' · first ' + listed + ' listed' : ''));
  fill('tracking-pages', selected.pages || [], (row, item) => {
    cell(row, item.url, 'wrap mono');
    cell(row, item.host || '—', 'muted');
    button(row, 'Copy', () => copyText(item.url));
  }, 'No page recorded for this ID.');
}
async function startRotator() {
  const result = await perform(null, 'iprotator-start');
  if (result?.state === 'failed') {
    message(result.last_error || 'IP rotator failed to start; review the rotator error below.', false);
  } else if (result?.running) {
    message('IP rotator starting; mubeng launches after the live pool validates.', true);
  } else {
    message('IP rotator did not start; review the rotator error below.', false);
  }
  return result;
}
async function stopRotator() {
  const result = await perform(null, 'iprotator-stop');
  message(result?.running ? 'IP rotator stop requested.' : 'IP rotator stopped.', true);
  return result;
}
async function toggleRotator() {
  return state.rotator?.running ? stopRotator() : startRotator();
}
function renderRotator() {
  const data = state.rotator;
  const pool = Array.isArray(data?.pool) ? data.pool : [];
  const sources = Array.isArray(data?.sources) ? data.sources : [];
  const gateway = data?.gateway || null;
  metrics('rotator-summary', [
    { label: 'State', value: data ? text(data.state).toUpperCase() : 'OFF', foot: data?.running ? 'refreshing on a timer' : 'not rotating' },
    { label: 'Live pool', value: data?.pool_size ?? 0, foot: 'validated proxies' },
    { label: 'Engine', value: 'mubeng', foot: gateway?.running ? 'HTTP per request' : 'gateway stopped' },
    { label: 'Parsed', value: data?.candidates ?? 0, foot: 'from GitHub lists' },
    { label: 'Dead', value: data?.dead ?? 0, foot: 'did not pass the check' },
    { label: 'Sources', value: sources.length, foot: 'repositories' },
    { label: 'Last refresh', value: data?.last_refresh ? timeValue(data.last_refresh) : '—', foot: data?.refreshing ? 'refreshing now' : 'check URL below' }
  ]);
  setTag('rotator-gateway-state', gateway ? text(gateway.state || 'off').toUpperCase() : 'OFF',
    gateway?.running ? 'green' : gateway?.state === 'failed' ? 'red' : '');
  setText('rotator-gateway-note', gateway?.running
    ? 'mubeng is rotating requests from ' + (gateway.proxies || 0) + ' validated prox' + (gateway.proxies === 1 ? 'y' : 'ies') + ' on a loopback listener.'
    : 'Start the rotator to launch mubeng on a loopback port.');
  const gatewayBox = clear('rotator-gateway');
  if (gatewayBox) {
    if (!gateway) kvRow(gatewayBox, 'Engine', 'not loaded');
    else {
      kvRow(gatewayBox, 'Engine', 'mubeng' + (gateway.version ? ' · ' + gateway.version : ''));
      kvRow(gatewayBox, 'Gateway', gateway.proxy || 'not running');
      kvRow(gatewayBox, 'Rotation', 'every ' + (gateway.rotate_after || 1) + ' request(s) · ' + (gateway.method || 'random'));
      kvRow(gatewayBox, 'Proxies handed over', gateway.proxies || 0);
      kvRow(gatewayBox, 'Last exit IP', gateway.exit_ip || '—');
      kvRow(gatewayBox, 'Process', gateway.pid ? 'pid ' + gateway.pid : 'stopped');
      kvRow(gatewayBox, 'Restarts', gateway.restarts || 0);
      kvRow(gatewayBox, 'HTTPS egress', gateway.https_egress || 'mubeng gateway (CONNECT)');
      kvRow(gatewayBox, 'Jobs through gateway', (gateway.jobs_ok || 0) + ' ok / ' + (gateway.jobs_failed || 0) + ' failed');
      kvRow(gatewayBox, 'Binary', gateway.binary || 'not found');
      kvRow(gatewayBox, 'Log', gateway.log || '—');
      if (gateway.last_error) kvRow(gatewayBox, 'Gateway error', gateway.last_error);
      if (data?.last_error && data.last_error !== gateway.last_error) kvRow(gatewayBox, 'Rotator error', data.last_error);
    }
  }
  setTag('rotator-pool-state', data?.running ? (data.available ? 'READY' : 'STARTING') : 'STOPPED',
    data?.running ? (data.available ? 'green' : 'amber') : '');
  setText('rotator-source-note', data
    ? (data.refreshing ? 'Refresh in progress; previous pool stays usable until it finishes.' : 'Sources are fetched and parsed locally; failures are reported per repository.')
    : 'Start the rotator to harvest the configured GitHub lists.');
  setText('rotator-pool-note', data
    ? (data.pool_size ? data.pool_size + ' live prox' + (data.pool_size === 1 ? 'y' : 'ies') + ' · checked via ' + data.check_url : 'No live proxies yet. Start the rotator and wait for validation.')
    : 'Only proxies that answered the check with a valid exit IP are handed to mubeng.');
  fill('rotator-sources', sources, (row, item) => {
    cell(row, item.name, 'mono');
    cell(row, item.candidates || 0);
    cell(row, item.added || 0, item.added ? 'ok' : 'muted');
    cell(row, item.error || '—', item.error ? 'bad wrap' : 'muted');
  }, 'No sources configured.');
  fill('rotator-pool', pool, (row, item) => {
    cell(row, item.proxy, 'mono');
    cell(row, item.exit_ip || '—', 'muted mono');
    cell(row, (item.latency_ms ?? 0) + ' ms');
    cell(row, timeValue(item.last_checked), 'muted');
  }, data ? 'No validated proxies yet.' : 'Rotator status has not loaded.');
  if ($('rotator-start')) $('rotator-start').disabled = Boolean(data?.running);
  if ($('rotator-stop')) $('rotator-stop').disabled = !data?.running;
}
function candidateDisplay(candidate) {
  if (!candidate) return '—';
  if (candidate.tool === 'secretfinder' && candidate.raw) return text(candidate.raw);
  return text(candidate.value || candidate.raw || candidate.url || candidate.id);
}
function renderGallery(rows) {
  const box = $('gallery');
  if (!box) return;
  const shots = (rows || []).filter(item => item.screenshot).slice(0, 60);
  const key = shots.map(item => item.screenshot).join('|');
  if (key === galleryKey) return;
  galleryKey = key;
  box.replaceChildren();
  setText('gallery-note', shots.length
    ? shots.length + ' captured page(s). Images are served by the authenticated loopback console; open one for the full frame.'
    : 'No screenshots loaded. Enable “Capture headless screenshots” on HTTPX and run a probe; screenshots persist under Warden’s private data directory.');
  for (const candidate of shots) {
    const figure = document.createElement('figure');
    const link = document.createElement('a');
    const image = document.createElement('img');
    const caption = document.createElement('figcaption');
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.href = '/api/screenshot?path=' + encodeURIComponent(candidate.screenshot);
    image.src = link.href;
    image.loading = 'lazy';
    image.alt = 'Screenshot of ' + candidate.value;
    caption.textContent = candidate.value;
    caption.title = candidate.value;
    add(link, image);
    add(figure, link, caption);
    box.appendChild(figure);
  }
  if (!shots.length) {
    const placeholder = node('div', 'empty');
    add(placeholder, node('b', '', 'No visual captures'), 'HTTPX screenshots are opt-in and require a local browser runtime.');
    box.appendChild(placeholder);
    return;
  }
  // The daemon groups captures by normalized page URL and compares image
  // digests server-side. Fall back to the flat candidate gallery on failure.
  get('/api/screenshots').then(data => {
    if (state.page !== 'screenshots' || !box.isConnected) return;
    const groups = Array.isArray(data && data.groups) ? data.groups : [];
    if (!groups.length) return;
    box.replaceChildren();
    setText('gallery-note', data.group_count + ' page group(s), ' + data.capture_count
      + ' capture(s), ' + (data.changed_groups || 0)
      + ' changed. Grouped by page URL; open an image for the full frame.');
    for (const group of groups.slice(0, 40)) {
      const captures = group.captures || [];
      const latest = group.latest || captures[captures.length - 1];
      if (!latest || !latest.screenshot) continue;
      const figure = document.createElement('figure');
      const link = document.createElement('a');
      const image = document.createElement('img');
      const caption = document.createElement('figcaption');
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.href = '/api/screenshot?path=' + encodeURIComponent(latest.screenshot);
      image.src = link.href;
      image.loading = 'lazy';
      image.alt = 'Screenshot of ' + (group.page || latest.url || latest.screenshot);
      caption.textContent = (group.page || latest.url || latest.screenshot)
        + ' · ' + captures.length + ' capture(s)' + (group.latest_changed ? ' · CHANGED' : '');
      if (group.diff && group.diff.comparable) {
        caption.title = 'changed pixels ' + group.diff.changed_pixels
          + ' (' + Math.round((group.diff.changed_ratio || 0) * 100) + '%)';
      }
      add(link, image);
      add(figure, link, caption);
      box.appendChild(figure);
    }
  }).catch(() => {});
}
function sizeLabel(value) {
  const bytes = Number(value);
  if (!Number.isFinite(bytes) || bytes < 0) return '';
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(bytes < 10240 ? 1 : 0) + ' KB';
  return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
}
function statusTag(code) {
  const tone = code >= 500 ? 'red' : code >= 400 ? 'amber' : code >= 300 ? 'blue' : 'green';
  return tag(String(code), tone);
}
function liveStatus(value) {
  const status = Number(value);
  return Number.isFinite(status) && status >= 200 && status <= 500;
}
function activeEndpoint(endpoint) {
  return liveStatus(endpoint.status);
}
let endpointCache = { source: null, rows: [] };
function endpointList() {
  const source = state.surface?.endpoints || [];
  if (endpointCache.source === source) return endpointCache.rows;
  const seen = new Set();
  const rows = [];
  for (const endpoint of source) {
    if (!activeEndpoint(endpoint)) continue;
    if (seen.has(endpoint.url)) continue;
    seen.add(endpoint.url);
    rows.push(endpoint);
  }
  rows.sort((left, right) => {
    const host = text(left.host || hostOf(left.url)).localeCompare(text(right.host || hostOf(right.url)));
    if (host) return host;
    const statusOrder = Number(left.status) - Number(right.status);
    if (statusOrder) return statusOrder;
    return text(left.url).localeCompare(text(right.url));
  });
  endpointCache = { source, rows };
  return rows;
}
function endpointMatches(endpoint, filter, query) {
  if (filter === 'live') {
    if (!activeEndpoint(endpoint)) return false;
  }
  if (filter === 'params' && !(endpoint.params || []).length) return false;
  if (filter.startsWith('bucket-')) {
    const bucket = filter.slice(7);
    if (!(endpoint.params || []).some(name => state.bucketSets[bucket]?.has(text(name).toLowerCase()))) return false;
  }
  if (!query) return true;
  return [endpoint.url, endpoint.host, ...(endpoint.params || [])].join(' ').toLowerCase().includes(query);
}
function setEndpointSelection(url, updateHash = true) {
  if (state.selectedEndpoint === url) {
    if (updateHash && url) {
      const params = new URLSearchParams(location.hash.split('?')[1] || '');
      params.set('url', url);
      history.replaceState(null, '', '#/endpoints?' + params.toString());
    }
    return;
  }
  state.selectedEndpoint = url;
  state.requestedEndpoint = url;
  state.endpointLookup = null;
  state.endpointLookupBusy = false;
  state.endpointTab = 'overview';
  if (updateHash && url) {
    const params = new URLSearchParams(location.hash.split('?')[1] || '');
    params.set('url', url);
    history.replaceState(null, '', '#/endpoints?' + params.toString());
  }
  renderEndpoints();
}
function renderEndpoints() {
  const all = endpointList();
  const filter = state.endpointFilter || 'all';
  const query = text($('endpoint-search')?.value).trim().toLowerCase();
  const rows = all.filter(endpoint => endpointMatches(endpoint, filter, query));
  const activeTotal = state.surface?.endpoints_active ?? all.length;
  setText('endpoint-count', filter === 'all' && !query && rows.length === activeTotal
    ? String(rows.length) : rows.length + ' / ' + activeTotal);
  const filters = clear('endpoint-filter');
  if (filters) {
    const review = currentReview();
    const chips = [
      ['all', 'Active 200-500', activeTotal],
      ['params', 'With parameters', state.surface?.endpoints_active_with_params ?? all.filter(item => (item.params || []).length).length]
    ].concat(MANUAL_BUCKETS.map(bucket => ['bucket-' + bucket, state.paramCatalog?.categories?.[bucket]?.label || BUCKET_FALLBACK[bucket], review.counts[bucket] || 0]).filter(item => item[2]));
    for (const [value, label, count] of chips) {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'chip ' + (filter === value ? 'active' : '');
      add(chip, label, ' ', node('b', '', count));
      chip.addEventListener('click', safely(() => { state.endpointFilter = value; state.requestedEndpoint = null; state.endpointLookup = null; renderEndpoints(); }));
      filters.appendChild(chip);
    }
  }
  const list = clear('endpoint-list');
  if (!list) return;
  if (!rows.length) empty(list, 'No endpoints', 'Run a probe or clear the filter. Endpoints come from normalized candidates.');
  else {
    let lastHost = '';
    for (const endpoint of rows) {
      const host = endpoint.host || hostOf(endpoint.url);
      if (host !== lastHost) {
        list.appendChild(node('div', 'entity-list-group', host || 'unknown host'));
        lastHost = host;
      }
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'entity-row ' + (endpoint.url === state.selectedEndpoint ? 'active' : '');
      const top = node('div', 'row-top');
      add(top, node('span', 'path', pathOf(endpoint.url)));
      const params = endpoint.params || [];
      top.appendChild(params.length ? node('span', 'tag amber', params.length + 'p') : node('span', 'tag', '0p'));
      const size = sizeLabel(endpoint.size);
      if (size) top.appendChild(node('span', 'tag', size));
      const status = Number(endpoint.status);
      if (activeEndpoint(endpoint)) top.appendChild(statusTag(status));
      const meta = node('div', 'meta');
      if (params.length) add(meta, node('span', 'param', params.slice(0, 4).join(' · ')));
      else add(meta, node('span', '', technicalSample(endpoint)));
      add(row, top, meta);
      row.addEventListener('click', safely(() => setEndpointSelection(endpoint.url)));
      list.appendChild(row);
    }
    if (state.surface?.endpoints_truncated) {
      const more = action('Load more endpoints', () => {
        state.endpointLimit = Math.min(10000, (Number(state.endpointLimit) || 200) + 200);
        refresh();
      }, { className: 'sm' });
      more.classList.add('load-more');
      list.appendChild(more);
    }
  }
  if (!rows.some(item => item.url === state.selectedEndpoint)) {
    if (state.requestedEndpoint) {
      // Never substitute another host's endpoint for the one in the URL.
      state.selectedEndpoint = state.requestedEndpoint;
    } else {
      state.selectedEndpoint = rows[0]?.url || null;
      state.endpointTab = 'overview';
      if (state.selectedEndpoint) {
        const params = new URLSearchParams(location.hash.split('?')[1] || '');
        params.set('url', state.selectedEndpoint);
        history.replaceState(null, '', '#/endpoints?' + params.toString());
      }
    }
  }
  renderEndpointDetail();
  const total = state.surface?.endpoints_total ?? (state.surface?.endpoints || []).length;
  setText('endpoint-note', 'Showing ' + all.length + ' of ' + activeTotal + ' active endpoint(s) answering HTTP 200-500 · ' + total + ' normalized record(s) archived.' + (state.surface?.endpoints_truncated ? ' Use search or Load more to reach the rest.' : '') + ' Same-size endpoints stay listed. Parameters and review prompts are routing hints, not vulnerability claims. Scope and readiness stay daemon-enforced.');
}
function technicalSample(endpoint) {
  return (endpoint.technologies || []).map(item => text(item.name)).slice(0, 3).join(' · ') || (endpoint.methods || []).join(' · ') || 'no parameter names observed';
}
function exploitTarget(url) {
  try {
    const parsed = new URL(url);
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:')
      && [...parsed.searchParams.keys()].length > 0;
  } catch (error) { return false; }
}
function openExploitDialog(url) {
  if (!exploitTarget(url)) {
    message('Choose a URL with at least one query parameter before sending it to exploitation.', false);
    return;
  }
  const field = $('exploit-url');
  if (field) field.value = url;
  for (const input of document.querySelectorAll('#exploit-tools input[name="exploit-tool"]')) {
    input.checked = input.defaultChecked;
  }
  openDialog('exploit-dialog');
}
async function runExploitDialog() {
  const url = $('exploit-url')?.value.trim();
  if (!url) throw new Error('Select a parameterized URL first');
  const tools = [...document.querySelectorAll('#exploit-tools input[name="exploit-tool"]:checked')]
    .map(input => input.value);
  if (!tools.length) throw new Error('Select at least one exploitation tool');
  const result = await perform(null, 'exploit-url', { url, tools });
  closeDialog('exploit-dialog');
  message('Exploitation run started for ' + tools.join(', ') + '.', true);
  go('runs');
  return result;
}
function renderEndpointDetail() {
  const root = $('endpoint-detail');
  const inspector = $('endpoint-inspector');
  if (!root) return;
  const endpoint = (state.surface?.endpoints || []).find(item => item.url === state.selectedEndpoint);
  if (!endpoint) {
    const pending = state.endpointLookupBusy && state.page === 'endpoints';
    empty(root, pending ? 'Loading endpoint' : state.requestedEndpoint ? 'Endpoint not found' : 'Select an endpoint',
      pending ? 'Filtering the surface for the selected URL.'
        : state.requestedEndpoint
          ? 'No archived endpoint matches ' + state.requestedEndpoint + '.'
          : 'Choose an active normalized URL from the list to see parameters, provenance and evidence.');
    if (inspector) {
      inspector.replaceChildren();
      const block = node('div', 'inspector-block');
      add(block, node('div', 'inspector-title', 'Scope'), node('div', 'empty', 'No endpoint selected.'));
      inspector.appendChild(block);
    }
    return;
  }
  const live = activeEndpoint(endpoint);
  const candidate = findCandidate(endpoint.url);
  const index = candidate && Number.isInteger(candidate.index) ? candidate.index : null;
  const host = (state.surface?.hosts || []).find(item => item.host === (endpoint.host || hostOf(endpoint.url)));
  const params = endpoint.params || [];
  const buckets = [];
  for (const name of params) {
    const bucket = bucketForParameter(name);
    if (bucket && !buckets.includes(bucket)) buckets.push(bucket);
  }
  root.replaceChildren();
  const head = node('div', 'entity-detail-head');
  const crumbs = node('div', 'breadcrumbs');
  add(crumbs, icon('crosshair', 'icon-sm'), node('span', '', 'Surface'), node('span', 'dim', '/'), node('span', '', endpoint.host || hostOf(endpoint.url)));
  const title = node('div', 'detail-title');
  add(title, node('h2', '', pathOf(endpoint.url)));
  add(title, tag(params.length ? params.length + ' parameters' : 'no parameters', params.length ? 'amber' : ''),
    ...(live ? [statusTag(Number(endpoint.status))]
      : [tag(endpoint.status == null ? 'not probed' : 'not live 200-500', 'amber')]),
    ...(candidate ? [tag(candidate.tool || 'candidate', 'blue')] : []));
  const urlLine = node('div', 'detail-url', endpoint.url);
  urlLine.title = endpoint.url;
  const actions = node('div', 'detail-actions');
  add(actions, action('Copy URL', () => copyText(endpoint.url), { className: 'sm', icon: 'copy' }));
  if (index !== null) {
    add(actions,
      action('Handoff', () => perform(null, 'candidate-handoff', { index }), { className: 'sm', icon: 'upload' }),
      action('Burp', () => {
        if (confirm('Send candidate ' + index + ' to Burp Repeater for manual review?')) return perform(null, 'candidate-burp', { index, approved: true });
      }, { className: 'sm' }));
    if (candidate.kind === 'finding_candidate') {
      actions.appendChild(action('Verify', () => {
        const proof = prompt('Manual verification proof reference');
        if (proof && proof.trim()) return perform(null, 'candidate-verify', { index, proof: proof.trim() });
      }, { className: 'sm', icon: 'check' }));
    }
  }
  if (exploitTarget(endpoint.url)) {
    add(actions, action('Send to exploitation', () => openExploitDialog(endpoint.url), { className: 'sm', icon: 'terminal' }));
  }
  if (buckets.length) add(actions, action('Open review queue', () => go('review?bucket=' + buckets[0]), { className: 'sm', icon: 'flag' }));
  const tabs = node('div', 'detail-tabs');
  for (const [key, label, count] of [['overview', 'Overview', params.length], ['requests', 'Requests', (candidate?.evidence?.http || []).length], ['evidence', 'Evidence', candidate ? 1 : 0]]) {
    const tab = document.createElement('button');
    tab.type = 'button';
    tab.className = 'detail-tab ' + (state.endpointTab === key ? 'active' : '');
    add(tab, label);
    if (count) tab.appendChild(node('span', 'n', count));
    tab.addEventListener('click', safely(() => { state.endpointTab = key; renderEndpointDetail(); }));
    tabs.appendChild(tab);
  }
  add(head, crumbs, title, urlLine, actions, tabs);
  root.appendChild(head);
  const body = node('div', 'entity-detail-body');
  root.appendChild(body);
  if (!live) {
    body.appendChild(node('div', 'notice amber section', endpoint.status == null
      ? 'This archived URL has no HTTP status yet. It stays outside the live 200-500 list until a probe answers.'
      : 'HTTP status ' + endpoint.status + ' is outside the live 200-500 window. The URL stays archived only.'));
  }
  if (state.endpointTab === 'overview') {
    const section = node('div', 'detail-section');
    add(section, node('h3', '', 'Observed parameters'));
    if (!params.length) empty(section, 'No parameter names', 'The endpoint itself is still useful; discovery tools can add hidden parameters.');
    else {
      const table = node('div', 'param-table');
      const header = node('div', 'param-row head');
      for (const label of ['Name', 'Bucket', 'Context', 'Scope', '']) header.appendChild(node('span', '', label));
      table.appendChild(header);
      for (const name of params) {
        const bucket = bucketForParameter(name);
        const row = node('div', 'param-row');
        add(row, node('span', 'name', name));
        const bucketCell = node('span', '');
        if (bucket) bucketCell.appendChild(tag(state.paramCatalog?.categories?.[bucket]?.label || BUCKET_FALLBACK[bucket], 'amber'));
        else bucketCell.textContent = '—';
        add(row, bucketCell, node('span', 'sample', host?.host || endpoint.host || hostOf(endpoint.url) || 'observed in URL'), node('span', '', state.status?.scope_enforced ? 'in scope' : 'check'));
        const actionCell = node('span', '');
        actionCell.appendChild(action('Filter', () => {
          if ($('parameter-search')) $('parameter-search').value = name;
          state.parameterQuery = name;
          go('parameters');
          renderParameters();
        }, { className: 'ghost sm' }));
        row.appendChild(actionCell);
        table.appendChild(row);
      }
      section.appendChild(table);
    }
    body.appendChild(section);
    if (buckets.length) {
      const promptSection = node('div', 'detail-section');
      promptSection.appendChild(node('h3', '', 'Review prompts'));
      for (const bucket of buckets.slice(0, 3)) {
        const attack = state.attacks.find(item => item.bucket === bucket);
        const prompt = node('div', 'review-prompt');
        const top = node('div', 'top');
        add(top, node('b', '', state.paramCatalog?.categories?.[bucket]?.label || BUCKET_FALLBACK[bucket]), tag('manual', 'amber'));
        add(prompt, top, node('p', '', attack?.safe_validation || 'Inspect the parameter in context with two identities or a controlled request; no automatic exploitation.'));
        if (attack?.exploit_intent) add(prompt, node('div', 'muted', 'Exploit path requires separate approval: ' + attack.exploit_intent));
        promptSection.appendChild(prompt);
      }
      body.appendChild(promptSection);
    }
    const tech = node('div', 'detail-section');
    tech.appendChild(node('h3', '', 'Technology context'));
    if (!(endpoint.technologies || []).length) tech.appendChild(node('div', 'muted', 'No fingerprints attached to this edge.'));
    else {
      const chips = node('div', 'chips');
      for (const item of endpoint.technologies) chips.appendChild(tag(text(item.name) + (item.version ? ' ' + item.version : ''), 'blue'));
      tech.appendChild(chips);
    }
    body.appendChild(tech);
  } else if (state.endpointTab === 'requests') {
    const section = node('div', 'detail-section');
    add(section, node('h3', '', 'Captured requests'));
    const evidenceRows = candidate?.evidence?.http || [];
    if (!evidenceRows.length) empty(section, 'No captured requests', 'HTTP evidence is attached by validators and probes that opt in to evidence capture.');
    else {
      const table = node('div', 'request-table');
      const header = node('div', 'request-row head');
      for (const label of ['#', 'Method', 'Status', 'Path', 'ID']) header.appendChild(node('span', '', label));
      table.appendChild(header);
      evidenceRows.forEach((item, position) => {
        const row = node('div', 'request-row');
        add(row, node('span', '', position + 1), node('span', '', item.method || 'GET'), node('span', '', item.status ?? '—'), node('span', 'path', item.path || item.url || '—'), node('span', '', item.id ?? '—'));
        table.appendChild(row);
      });
      section.appendChild(table);
    }
    body.appendChild(section);
  } else {
    const section = node('div', 'detail-section');
    add(section, node('h3', '', 'Candidate evidence'));
    if (!candidate) empty(section, 'No candidate record', 'This endpoint is a normalized URL without an attached observation.');
    else {
      section.appendChild(node('pre', 'result', pretty({
        index: candidate.index, tool: candidate.tool, kind: candidate.kind, value: candidate.value,
        raw: candidate.raw, evidence: candidate.evidence, verified: candidate.verified, proof: candidate.proof
      })));
      section.appendChild(navAction('Open findings & evidence', 'findings', { className: 'sm', icon: 'file' }));
    }
    body.appendChild(section);
  }
  if (inspector) {
    inspector.replaceChildren();
    const scopeBlock = node('div', 'inspector-block');
    add(scopeBlock, node('div', 'inspector-title', 'Scope'));
    const scopeBox = node('div', 'scope-box');
    const line = node('div', 'line');
    add(line, icon(state.status?.scope_enforced ? 'check-circle' : 'alert', 'icon-sm'),
      state.status?.scope_enforced ? 'Scope enforced' : 'Scope not enforced');
    add(scopeBox, line, node('div', 'rule', (state.status?.scope_rules || [])[0] || 'No rule text reported'));
    add(scopeBox, node('div', 'sub', state.status?.scope_enforced ? 'Supervisor rechecks every target.' : 'Confirm scope before continuing.'));
    scopeBlock.appendChild(scopeBox);
    inspector.appendChild(scopeBlock);
    const provenance = node('div', 'inspector-block');
    add(provenance, node('div', 'inspector-title', 'Provenance'));
    const kv = node('div', 'kv');
    for (const [label, value] of [
      ['Source', candidate?.tool || 'surface'], ['Kind', candidate?.kind || 'endpoint'],
      ['Candidate', index !== null ? '#' + index : 'none'], ['Host', endpoint.host || hostOf(endpoint.url)],
      ['Parameters', params.length], ['Tech', (endpoint.technologies || []).length],
      ['First seen', timeValue(endpoint.first_seen)], ['Last seen', timeValue(endpoint.last_seen)]
    ]) {
      const row = node('div');
      add(row, node('span', '', label), node('b', '', value));
      kv.appendChild(row);
    }
    provenance.appendChild(kv);
    inspector.appendChild(provenance);
    const facts = node('div', 'inspector-block');
    add(facts, node('div', 'inspector-title', 'Host facts'));
    const factList = node('div', 'kv');
    for (const [label, value] of [
      ['Endpoints', host?.endpoints ?? '—'], ['Assets', host?.assets ?? '—'], ['Findings', host?.findings ?? '—'],
      ['ASN', (host?.asn || []).join(' · ') || '—'], ['WAF', (host?.waf || []).join(' · ') || '—']
    ]) {
      const row = node('div');
      add(row, node('span', '', label), node('b', '', value));
      factList.appendChild(row);
    }
    facts.appendChild(factList);
    inspector.appendChild(facts);
  }
}
function parameterRows() {
  const summary = Array.isArray(state.surface?.parameters) ? state.surface.parameters : null;
  if (summary) {
    const index = new Map();
    for (const row of summary) {
      const name = text(row?.name);
      if (!name) continue;
      const hosts = Array.isArray(row.hosts) ? row.hosts : [];
      const examples = Array.isArray(row.examples) ? row.examples : [];
      const buckets = new Set();
      const bucket = bucketForParameter(name);
      if (bucket) buckets.add(bucket);
      index.set(name, {
        name, endpoints: { size: Number(row.endpoints) || 0 },
        hosts: new Set(hosts.map(text)), examples: new Set(examples.map(text)), buckets
      });
    }
    return [...index.values()].sort((left, right) => left.name.localeCompare(right.name));
  }
  const index = new Map();
  const endpoints = state.surface?.endpoints || endpointList();
  for (const endpoint of endpoints) {
    for (const name of endpoint.params || []) {
      let item = index.get(name);
      if (!item) {
        item = { name, endpoints: new Set(), hosts: new Set(), examples: new Set(), buckets: new Set() };
        index.set(name, item);
      }
      item.endpoints.add(endpoint.url);
      item.hosts.add(endpoint.host || hostOf(endpoint.url));
      if (item.examples.size < 3) item.examples.add(endpoint.url);
      const bucket = bucketForParameter(name);
      if (bucket) item.buckets.add(bucket);
    }
  }
  return [...index.values()].sort((left, right) => left.name.localeCompare(right.name));
}
function renderParameters() {
  const search = text($('parameter-search')?.value).trim().toLowerCase();
  const bucket = $('parameter-bucket')?.value || '';
  state.parameterQuery = search;
  state.parameterBucket = bucket;
  const rows = parameterRows().filter(item => {
    if (bucket && !item.buckets.has(bucket)) return false;
    if (!search) return true;
    return [item.name, ...item.hosts].join(' ').toLowerCase().includes(search);
  });
  const parameterTotal = state.surface?.parameters_total ?? parameterRows().length;
  const activeTotal = state.surface?.endpoints_active_with_params
    ?? endpointList().filter(endpoint => (endpoint.params || []).length).length;
  setText('parameter-summary', parameterTotal + ' distinct name(s) · ' + activeTotal + ' active endpoint(s) with parameters · ' + state.attacks.length + ' playbook(s)');
  fill('parameter-rows', rows, (row, item) => {
    cell(row, item.name, 'mono');
    cell(row, item.endpoints.size);
    cell(row, [...item.hosts].join(', '), 'muted');
    const bucketCell = cell(row, '', '');
    if (!item.buckets.size) bucketCell.textContent = '—';
    else for (const name of item.buckets) bucketCell.appendChild(tag(state.paramCatalog?.categories?.[name]?.label || BUCKET_FALLBACK[name], 'amber'));
    cell(row, [...item.examples].slice(0, 2).join('  '), 'muted mono');
    const actions = document.createElement('td');
    actions.className = 'actions';
    actions.appendChild(action('Open', () => openEndpoint([...item.examples][0]), { className: 'ghost sm' }));
    if (exploitTarget([...item.examples][0])) {
      actions.appendChild(action('Exploit', () => openExploitDialog([...item.examples][0]), { className: 'sm' }));
    }
    row.appendChild(actions);
  }, 'No observed parameters.');
  setText('parameter-note', 'Parameter names come from every stored URL: archive results, JavaScript and deep-crawl discoveries, arjun/x8 findings and URL query strings. A matching bucket routes the endpoint to a manual playbook; it does not prove a vulnerability.' + (state.surface?.parameters_truncated ? ' Showing the top ' + parameterRows().length + ' of ' + parameterTotal + ' names.' : ''));
  renderPlaybooks();
}
function renderPlaybooks() {
  const root = clear('parameter-playbooks');
  if (!root) return;
  const bucket = state.parameterBucket || '';
  const rows = state.attacks.filter(item => !bucket || item.bucket === bucket);
  if (!rows.length) {
    empty(root, 'No playbooks loaded', 'The daemon has not returned parameter playbooks for this view.');
    return;
  }
  const grid = node('div', 'archetype-grid');
  for (const attack of rows.slice(0, 12)) {
    const card = node('div', 'archetype-card');
    const top = node('div', 'top');
    add(top, node('b', '', attack.label || attack.id), tag(attack.bucket || 'manual', 'amber'));
    const paragraph = node('p', '', attack.detection || attack.safe_validation || 'Review the parameter in context; validation is separate from discovery.');
    const foot = node('div', 'foot');
    for (const shape of (attack.input_shapes || []).slice(0, 3)) foot.appendChild(tag(shape, 'blue'));
    if (attack.manual_review) foot.appendChild(tag('manual review', 'amber'));
    add(card, top, paragraph, foot);
    grid.appendChild(card);
  }
  root.appendChild(grid);
}
function renderJavaScript() {
  const query = text($('js-search')?.value).trim().toLowerCase();
  const rows = scriptRows();
  const filtered = rows.filter(candidate => !query || [candidate.value, candidate.raw, candidate.tool].join(' ').toLowerCase().includes(query));
  fill('js-rows', filtered, (row, candidate) => {
    cell(row, candidateDisplay(candidate), 'mono');
    cell(row, candidate.tool || '—', 'muted');
    cell(row, candidate.kind || 'candidate', 'muted');
    cell(row, hostOf(candidate.value), 'muted');
    button(row, 'Open', () => openCandidate(candidate));
  }, 'No script observations.');
  const secrets = secretRows();
  const filteredSecrets = secrets.filter(candidate => !query || [candidate.value, candidate.raw, candidate.tool].join(' ').toLowerCase().includes(query));
  fill('js-secret-rows', filteredSecrets, (row, candidate) => {
    cell(row, candidateDisplay(candidate), 'mono');
    findingColumns(row, candidate);
    cell(row, candidate.tool || '—', 'muted');
    button(row, 'Open', () => openCandidate(candidate));
  }, 'No secret-shaped candidates.');
  setText('js-note', rows.length + ' script endpoint(s) and observation(s) from script-discovery and js-analyze stages. Stored JS reports and beautified copies are under the Warden data root js-analysis folder.');
  setText('js-secret-note', secrets.length + ' secret-shaped or JavaScript-analysis candidate(s) from JavaScript-capable tools. Values are not shown; verify manually in Findings.');
}
function renderContent() {
  const query = text($('content-search')?.value).trim().toLowerCase();
  const rows = state.candidates.filter(candidate => CONTENT_TOOLS.includes(candidate.tool));
  const filtered = rows.filter(candidate => !query || [candidate.value, candidate.tool].join(' ').toLowerCase().includes(query));
  fill('content-rows', filtered, (row, candidate) => {
    cell(row, candidateDisplay(candidate), 'mono');
    cell(row, candidate.tool || '—', 'muted');
    cell(row, hostOf(candidate.value), 'muted');
    cell(row, candidate.kind || 'candidate', 'muted');
    button(row, 'Open', () => openCandidate(candidate));
  }, 'No content-discovery observations.');
  setText('content-note', rows.length + ' content observation(s) from directory and file discovery. Hidden paths are not automatically findings.');
}
function openEndpoint(url) {
  if (!url) return;
  state.endpointFilter = 'all';
  state.endpointTab = 'overview';
  state.endpointLookup = url;
  state.endpointLookupBusy = true;
  state.requestedEndpoint = url;
  if ($('endpoint-search')) $('endpoint-search').value = '';
  go('endpoints?url=' + encodeURIComponent(url));
}
function openCandidate(candidate) {
  if (!candidate) return;
  if (/^https?:\/\//i.test(text(candidate.value))) openEndpoint(candidate.value);
  else { report(candidate, 'candidate ' + (candidate.index ?? 'record')); setDrawer(true); }
}
function renderWorkflows() {
  renderArchetypes();
  renderGuidedTools();
  renderPresetOptions();
  renderPresetCards();
  const count = state.archetypes.length;
  const deep = state.archetypes.find(item => item.id === 'haddix-deep-recon');
  const app = state.archetypes.find(item => item.id === 'haddix-app-deep-dive');
  const quick = state.archetypes.find(item => item.id === 'quick-urls-inject');
  const exploit = state.archetypes.find(item => item.id === 'exploitation-only');
  setText('archetype-note', count + ' curated archetype(s). ' +
    (deep ? 'Recon archetypes are enumeration-only and use explicit per-stage caps and finite timeouts: deep recon covers ASN, DNS, ports, TLS, archive/crawl, JavaScript, technology, WAF/GraphQL hints, directories and parameters. ' : '') +
    (app ? 'Application Deep Dive stays on one app and maps its JavaScript, content and hidden parameters before manual review. ' : '') +
    (quick ? 'Quick URLs skips broad discovery and starts from gau/katana/JavaScript. ' : '') +
    (exploit ? 'Exploitation Only contains only exploitation tools and takes one parameterized URL; send one from an endpoint detail or the parameter index. ' : '') +
    'Recon review queues are manual; no exploitation tool runs in a recon archetype.');
  setText('preset-note', state.presets.length
    ? state.presets.length + ' saved preset(s). Loading one changes the builder only; it launches nothing.'
    : 'No saved presets. Save a workflow in the builder to make it available here.');
}
function renderArchetypes() {
  const root = clear('archetype-cards');
  if (!root) return;
  if (!state.archetypes.length) {
    empty(root, 'No archetypes loaded', 'The daemon has not returned its curated workflow library.');
    return;
  }
  for (const archetype of state.archetypes) {
    const card = node('div', 'archetype-card');
    const top = node('div', 'top');
    add(top, node('b', '', archetype.name || archetype.id), tag(archetype.mode === 'continuous' ? 'continuous' : 'one-shot', 'blue'));
    const paragraph = node('p', '', archetype.description || '');
    const foot = node('div', 'foot');
    add(foot, tag((archetype.pipeline?.nodes || []).length + ' stages', ''), tag((archetype.phases || []).length + ' phases', ''));
    foot.appendChild(action('Load into builder', () => { applyArchetype(archetype); go('workflows/builder'); }, { className: 'sm primary', icon: 'arrow-left' }));
    add(card, top, paragraph, foot);
    root.appendChild(card);
  }
}
function applyArchetype(archetype) {
  const target = $('wf-target')?.value.trim() || $('w-target')?.value.trim() || $('guided-target')?.value.trim();
  if (target && $('wf-target')) $('wf-target').value = target;
  if ($('wf-name')) $('wf-name').value = archetype.pipeline?.name || archetype.id;
  if ($('wf-mode')) $('wf-mode').value = archetype.mode || 'oneshot';
  if ($('wf-interval')) $('wf-interval').value = archetype.interval ?? 86400;
  if ($('wf-max-targets')) $('wf-max-targets').value = archetype.pipeline?.max_targets ?? 0;
  if ($('wf-timeout')) $('wf-timeout').value = archetype.pipeline?.timeout ?? 0;
  workflowPhaseByNode = new Map();
  for (const phase of archetype.phases || []) {
    for (const id of phase.nodes || []) workflowPhaseByNode.set(id, phase.name || phase.id);
  }
  workflowNodes = (archetype.pipeline?.nodes || []).map(workflowStageFromNode);
  renderWorkflow();
  const extras = (archetype.notes || []).join(' ');
  message('Loaded ' + (archetype.name || archetype.id) + '. Review target, caps and missing tools; nothing has launched.' + (extras ? ' ' + extras : ''), true);
}
function workflowStage(id, tool, from, output, extra = {}) {
  return Object.assign({
    id, tool, from: Array.isArray(from) ? from : [], kind: '', transform: '', output,
    max_targets: null, params_only: false, on_upstream_failure: 'continue',
    options: {}, phase: 'custom'
  }, extra);
}
function workflowStageFromNode(source) {
  const input = source.input === 'target' ? {} : source.input || {};
  const params = Boolean(input.params_only || (source.tool === 'url-triage' && source.options?.params_only));
  return workflowStage(source.id, source.tool, input.from || [], source.output || '', {
    kind: input.kind || '', transform: input.transform || '', max_targets: source.max_targets ?? null,
    params_only: params,
    on_upstream_failure: source.on_upstream_failure === 'skip' ? 'skip' : 'continue',
    options: source.options || {}, phase: workflowPhaseByNode.get(source.id) || 'custom'
  });
}
function phaseFor(item) {
  return item.phase || workflowPhaseByNode.get(item.id) || 'custom';
}
function defaultPrefixForTool(tool) {
  const row = state.readiness.find(item => item.tool === tool);
  return String(row?.default_prefix_flags ?? '');
}
function removeWorkflowStage(item) {
  const index = workflowNodes.indexOf(item);
  if (index < 0) return;
  workflowNodes.splice(index, 1);
  // Removing a stage must not leave dangling FROM references in downstream
  // stages; they become target stages when no dependency remains.
  for (const stage of workflowNodes) {
    stage.from = (stage.from || []).filter(reference => reference !== item.id);
  }
  if (editingStage === item) editingStage = null;
  renderWorkflow();
  message('Removed stage ' + item.id + '. Downstream FROM references were updated.', true);
}
function openStageEditor(item) {
  editingStage = item;
  setText('stage-edit-title', 'Edit stage ' + item.id);
  $('wf-edit-id').value = item.id;
  $('wf-edit-tool').value = item.tool;
  $('wf-edit-from').value = (item.from || []).join(',');
  $('wf-edit-kind').value = item.kind || '';
  $('wf-edit-transform').value = item.transform || '';
  $('wf-edit-output').value = item.output || '';
  $('wf-edit-max').value = item.max_targets ?? '';
  $('wf-edit-params').checked = Boolean(item.params_only);
  const options = { ...(item.options || {}) };
  const savedPrefix = hasOwn(options, 'prefix_flags') ? options.prefix_flags : options.native_args;
  delete options.prefix_flags;
  delete options.native_args;
  editingPrefixDefault = defaultPrefixForTool(item.tool);
  $('wf-edit-prefix').value = savedPrefix !== undefined && savedPrefix !== null ? String(savedPrefix) : editingPrefixDefault;
  $('wf-edit-options').value = JSON.stringify(options, null, 2);
  openDialog('stage-edit-dialog');
}
function saveStageEditor() {
  if (!editingStage) return;
  const tool = $('wf-edit-tool').value.trim();
  if (!tool) throw new Error('Tool is required');
  const from = $('wf-edit-from').value.split(',').map(value => value.trim()).filter(Boolean);
  for (const reference of from) {
    if (reference === editingStage.id) throw new Error('A stage cannot read its own output');
    if (!workflowNodes.some(item => item.id === reference && item !== editingStage)) {
      throw new Error('From stage ' + reference + ' must be added first');
    }
  }
  const options = jsonObject($('wf-edit-options').value, 'Stage options');
  delete options.prefix_flags;
  delete options.native_args;
  const newDefault = defaultPrefixForTool(tool);
  let prefix = $('wf-edit-prefix').value.trim();
  if (tool !== editingStage.tool && (prefix === editingPrefixDefault.trim() || !prefix)) prefix = newDefault.trim();
  if (prefix && prefix !== newDefault.trim()) options.prefix_flags = prefix;
  const paramsOnly = $('wf-edit-params').checked;
  if (tool === 'url-triage' && paramsOnly && options.params_only === undefined) options.params_only = true;
  const maximum = $('wf-edit-max').value.trim() ? number('wf-edit-max') : null;
  Object.assign(editingStage, {
    tool, from, kind: $('wf-edit-kind').value, transform: $('wf-edit-transform').value,
    output: $('wf-edit-output').value, max_targets: maximum, params_only: paramsOnly, options
  });
  editingStage = null;
  closeDialog('stage-edit-dialog');
  renderWorkflow();
  message('Stage updated. Nothing has been launched.', true);
}
function renderWorkflow() {
  fill('wf-rows', workflowNodes, (row, item) => {
    cell(row, item.id, 'mono');
    cell(row, phaseFor(item), 'muted');
    cell(row, item.tool);
    cell(row, item.from.length ? item.from.join(', ') : 'target', 'muted');
    cell(row, item.output || 'default', 'muted');
    cell(row, item.max_targets ?? 'unlimited', 'muted');
    cell(row, item.params_only ? 'yes' : 'no', item.params_only ? 'warn' : 'muted');
    cell(row, JSON.stringify(item.options || {}), 'muted mono');
    const actions = cell(row, '');
    actions.style.whiteSpace = 'nowrap';
    actions.appendChild(action('Edit', () => openStageEditor(item), { className: 'sm' }));
    actions.appendChild(document.createTextNode(' '));
    actions.appendChild(action('Remove', () => removeWorkflowStage(item), { className: 'sm danger' }));
  }, 'No stages yet. Load an archetype or add one below.');
  const graph = clear('wf-graph');
  if (graph) {
    if (!workflowNodes.length) {
      graph.appendChild(node('span', 'muted tiny', 'No stages to map.'));
    } else {
      workflowNodes.forEach((item, index) => {
        if (index) graph.appendChild(node('span', 'graph-arrow', '→'));
        const box = node('span', 'graph-node');
        add(box, node('b', '', item.id), node('span', 'tool', item.tool), node('span', 'phase', phaseFor(item)));
        box.title = item.tool + ' · ' + (item.from.length ? 'from ' + item.from.join(', ') : 'from target');
        graph.appendChild(box);
      });
    }
  }
  setText('wf-note', workflowNodes.length + ' stage(s). FROM target means the stage reads the workflow target; type upstream stage IDs in FROM to chain stages. Local triage stages send no traffic; every other stage still needs its tool installed and an in-scope target.');
  setText('builder-title', workflowNodes.length ? 'Builder · ' + ($('wf-name')?.value.trim() || 'untitled') : 'Builder');
}
function renderPipelinePreview(preview) {
  const root = clear('pipeline-preview-cards');
  if (!root || !preview || !Array.isArray(preview.nodes)) return;
  if (!preview.nodes.length) {
    root.appendChild(node('span', 'muted tiny', 'No stages to preview.'));
    return;
  }
  for (const row of preview.nodes) {
    const plan = row.example_plan || {};
    const card = node('div', 'preview-card' + (row.skipped ? ' skipped' : ''));
    const head = node('div', 'preview-card-head');
    const verdict = row.skipped ? tag('skipped', 'amber')
      : plan.valid === false ? tag('invalid', 'red') : tag('ready', 'green');
    add(head, node('b', '', row.id + ' · ' + row.tool), verdict);
    card.appendChild(head);
    if (row.skipped) {
      card.appendChild(node('div', 'preview-reason',
        plan.skip_reason || 'This stage will be skipped.'));
    } else if (Array.isArray(plan.argv) && plan.argv.length) {
      card.appendChild(node('div', 'preview-args mono', plan.argv.join(' ')));
    } else if (plan.note) {
      card.appendChild(node('div', 'preview-reason', plan.note));
    }
    root.appendChild(card);
  }
}
function renderPresetOptions() {
  for (const id of ['preset-select', 'schedule-preset']) {
    const select = $(id);
    if (!select) continue;
    const previous = select.value;
    select.replaceChildren();
    if (!state.presets.length) {
      const option = document.createElement('option');
      option.value = '';
      option.textContent = 'No saved presets';
      select.appendChild(option);
    }
    for (const preset of state.presets) {
      const option = document.createElement('option');
      option.value = preset.name;
      option.textContent = preset.name + (preset.error ? ' · invalid' : ' · ' + (preset.nodes ?? 0) + ' steps');
      select.appendChild(option);
    }
    if (previous) select.value = previous;
  }
  if ($('schedule-add')) $('schedule-add').disabled = !state.presets.length;
}
function renderPresetCards() {
  const root = clear('preset-cards');
  if (!root) return;
  if (!state.presets.length) {
    empty(root, 'No saved presets', 'Save a workflow in the builder to keep it here.');
    return;
  }
  for (const preset of state.presets) {
    const card = node('div', 'preset-card');
    add(card, node('div', 'name', preset.name));
    const meta = node('div', 'meta');
    add(meta, tag((preset.nodes ?? 0) + ' stages'), preset.error ? tag('invalid', 'red') : tag('saved', 'green'));
    const actions = node('div', 'actions');
    add(actions,
      action('Load', () => loadPresetIntoBuilder(preset.name), { className: 'sm' }),
      action('Preview', () => perform(null, 'preset-preview', { name: preset.name }), { className: 'sm', icon: 'play' }));
    add(card, meta, actions);
    root.appendChild(card);
  }
}
function renderBuilder() {
  renderWorkflow();
  renderWorkflowBinding();
  renderPresetOptions();
  setText('wf-checkpoint-note', state.status?.checkpointing
    ? 'Durable checkpointing is on. A stage carrying a proxy, header, cookie or body override cannot be replayed after a restart: the resume plan reports "unsafe option" and blocks that stage. Use a saved auth profile instead, or delete the run record from Runs to re-run it.'
    : 'Durable checkpointing is off for this daemon: a completed stage is not resumable after a restart.');
}
function renderWorkflowBinding() {
  const profile = state.selectedWorkspace || $('ws-select')?.value || 'no profile';
  if ($('wf-bound-load')) $('wf-bound-load').disabled = !boundWorkflow;
  if (!boundWorkflow) {
    setText('wf-binding-note', profile + ': no workflow bound. Save a workflow, then bind it to this profile.');
    return;
  }
  setText('wf-binding-note', profile + ' → ' + boundWorkflow.preset + ' · ' + boundWorkflow.mode + ' · every ' + boundWorkflow.interval + 's');
}
function loadPresetIntoBuilder(name) {
  return get('/api/preset?name=' + encodeURIComponent(name)).then(spec => {
    applyWorkflowSpec(spec, name);
    go('workflows/builder');
    message('Loaded ' + name + ' into the builder. Nothing has launched.', true);
  });
}
function applyWorkflowSpec(spec, name) {
  if (!spec || !Array.isArray(spec.nodes)) throw new Error('Preset does not contain a workflow');
  $('wf-name').value = name;
  $('wf-target').value = spec.target || '';
  $('wf-max-targets').value = spec.max_targets ?? 0;
  $('wf-timeout').value = spec.timeout ?? 0;
  workflowPhaseByNode = new Map();
  workflowNodes = spec.nodes.map(workflowStageFromNode);
  renderWorkflow();
  renderBuilder();
}
function deleteRunRecord(runId) {
  if (!confirm('Delete the record for run ' + runId + '? This removes its resume checkpoint; candidates, evidence and reports are kept.')) return;
  return perform(() => loadCheckpointRuns(), 'checkpoint-run-delete', { run: runId });
}
function renderRuns() {
  const summary = clear('run-summary');
  if (summary) {
    metric(summary, 'Runs', state.runs.length, 'this workspace');
    metric(summary, 'Active', state.runs.filter(run => ['running', 'queued'].includes(run.state)).length, 'running or queued');
    metric(summary, 'Completed', state.runs.filter(run => ['completed', 'succeeded'].includes(run.state)).length, 'succeeded');
    metric(summary, 'Partial', state.runs.filter(run => run.state === 'partial').length, 'truncated or stage error');
    metric(summary, 'Failed', state.runs.filter(run => ['failed', 'killed', 'blocked'].includes(run.state)).length, 'terminal failure');
    metric(summary, 'Stages', state.runs.reduce((count, run) => count + (run.node_count ?? 0), 0), 'orchestration nodes');
  }
  fill('runs', state.runs, (row, run) => {
    cell(row, run.id, 'mono');
    cell(row, run.recipe || run.kind || run.name || '—');
    cell(row, run.target || '—', 'mono');
    const verdict = cell(row, '', '');
    verdict.appendChild(tag(runVerdict(run), statusTone(run.state)));
    cell(row, run.node_count ?? Object.keys(run.nodes || {}).length);
    cell(row, '', '');
    row.lastChild.appendChild(action('Open', () => go('runs/' + encodeURIComponent(run.id)), { className: 'sm', icon: 'arrow-left' }));
    if (['running', 'queued'].includes(run.state)) {
      row.lastChild.appendChild(action('Stop', () => {
        if (confirm('Stop run ' + run.id + '?')) return perform(null, 'stop-run', { run: run.id });
      }, { className: 'sm danger' }));
    } else {
      row.lastChild.appendChild(action('Delete', () => deleteRunRecord(run.id), { className: 'sm danger' }));
    }
  }, 'No workflow runs yet.');
  const archive = state.status?.results_db;
  setText('runs-note', state.runs.length + ' run(s). Stage completion is orchestration progress, not a traffic count.'
    + (archive?.enabled && archive.state === 'ready'
      ? ' SQLite archive: ' + archive.saves + ' save(s), ' + archive.candidates + ' candidate(s) at ' + archive.path + '.'
      : archive?.enabled ? ' SQLite archive: ' + (archive.state || 'waiting') + (archive.error ? ' · ' + archive.error : '') + '.' : ''));
  renderCheckpointRuns();
}
function renderCheckpointRuns() {
  const panel = $('checkpoint-runs-panel');
  const root = clear('checkpoint-runs');
  if (!panel || !root) return;
  const live = new Set(state.runs.map(run => run.id));
  const rows = (state.checkpointRuns || []).filter(run => run && run.run_id && !live.has(run.run_id));
  panel.hidden = !rows.length;
  if (!rows.length) return;
  setText('checkpoint-runs-note', rows.length + ' durable run(s) not in live history.');
  fill('checkpoint-runs', rows, (row, run) => {
    cell(row, run.run_id, 'mono');
    const actionCell = document.createElement('td');
    actionCell.appendChild(action('Open', () => go('runs/' + encodeURIComponent(run.run_id)), { className: 'sm' }));
    actionCell.appendChild(action('Delete', () => deleteRunRecord(run.run_id), { className: 'sm danger' }));
    row.appendChild(actionCell);
    cell(row, run.target || run.spec?.target || '—', 'mono');
    const stateCell = document.createElement('td');
    stateCell.appendChild(tag(run.state || 'unknown', statusTone(run.state)));
    row.appendChild(stateCell);
    cell(row, run.created_at ? timeValue(run.created_at) : '—', 'muted');
  }, 'No durable checkpoint runs.');
}
async function loadCheckpointRuns() {
  try {
    const data = await get('/api/checkpoint-runs?limit=100');
    state.checkpointRuns = Array.isArray(data) ? data : (data.runs || []);
  } catch (error) {
    if (error instanceof StaleResponse) return;
    state.checkpointRuns = [];
  }
  renderCheckpointRuns();
}
function runStateTone(value) {
  return statusTone(value) || 'amber';
}
function runVerdict(run) {
  if (!run || run.state !== 'partial') return run?.state || 'unknown';
  const reasons = [];
  if (Number(run.summary?.truncated || 0)) reasons.push('truncated');
  if (Number(run.summary?.held || 0)) reasons.push(run.summary.held + ' held');
  // A truncation-only run also carries a reason ("stage target caps: ...");
  // that is a configured bound, not a failed stage.
  if (/^stage error/i.test(run.reason || '')) reasons.push('stage error');
  return 'partial' + (reasons.length ? ' · ' + reasons.join(' · ') : '');
}
function renderRunDetail() {
  const run = state.runs.find(item => item.id === state.selectedRunId) || null;
  const progress = state.runProgress && state.runProgress.id === state.selectedRunId ? state.runProgress : null;
  const plan = state.resumePlan && state.resumePlan.run_id === state.selectedRunId ? state.resumePlan : null;
  for (const id of ['run-detail-summary', 'run-detail-gates', 'run-detail-caps', 'run-detail-feed']) {
    const body = $(id);
    if (body?.parentElement) body.parentElement.hidden = !run;
  }
  const title = run?.recipe || run?.kind || run?.name || plan?.kind || state.selectedRunId || 'Run';
  setText('run-detail-title', title);
  setText('run-detail-crumb', state.selectedRunId || 'run');
  const meta = clear('run-detail-meta');
  if (meta) {
    if (run) {
      add(meta, node('span', 'mono', run.target || 'target not recorded'), node('span', 'dot'),
        tag(runVerdict(run), runStateTone(run.state)), node('span', '', (run.node_count ?? progress?.stages_total ?? 0) + ' stages'));
      if (run.reason) add(meta, node('span', 'bad', run.reason));
    } else if (plan) {
      add(meta, node('span', 'mono', state.selectedRunId || 'run'), node('span', 'dot'),
        tag(plan.state, statusTone(plan.state)), node('span', '', (plan.nodes?.length || 0) + ' durable stages'));
    } else {
      add(meta, node('span', 'mono', state.selectedRunId || 'run not found'));
    }
  }
  const terminal = !run || !['running', 'queued'].includes(run.state);
  if ($('run-detail-stop')) $('run-detail-stop').disabled = terminal;
  // Built-in tools keep no captured report, so this control could never be used
  // there; hide it rather than leaving a permanently disabled button.
  if ($('run-detail-log')) $('run-detail-log').hidden = !Boolean(run && runJob(run)?.report);
  setTag('run-detail-state', run ? runVerdict(run) : (plan?.state || 'unknown'),
    run ? runStateTone(run.state) : runStateTone(plan?.state));
  const phases = clear('run-detail-phases');
  if (phases) {
    phases.hidden = !run || !progress;
    renderPhaseRail(phases, progress?.stages || []);
  }
  const board = clear('run-detail-board');
  if (!board) return;
  if (run && progress) renderRunNotices(board, progress);
  if (!run && !plan) {
    empty(board, 'Run not found', 'The selected run is not in the current workspace history or durable checkpoint store. Return to Runs and choose another.');
    setText('run-detail-board-note', 'No run selected.');
    renderResumePlan(null, null);
    return;
  }
  if (!run) {
    empty(board, 'Checkpoint-only run', 'This run is not in the live history. The resume plan below comes from the durable checkpoint store.');
    setText('run-detail-board-note', 'Durable checkpoint data only; no live stage snapshot.');
  } else if (!progress) {
    empty(board, 'Waiting for stage state', 'The daemon did not return stage progress for this run. Use Activity if the run just started.');
    setText('run-detail-board-note', 'No stage snapshot yet.');
  } else {
    setText('run-detail-board-note', (progress.stages_completed ?? 0) + ' / ' + (progress.stages_total ?? 0) + ' terminal · stage completion is orchestration progress, not traffic.');
    const grouped = new Map();
    for (const stage of progress.stages || []) {
      const key = phaseKeyForStage(stage);
      if (!grouped.has(key)) grouped.set(key, []);
      grouped.get(key).push(stage);
    }
    for (const phase of PHASES) {
      const stages = grouped.get(phase.key) || [];
      if (!stages.length) continue;
      const group = node('div', 'stage-group');
      const head = node('div', 'stage-group-head');
      add(head, icon(phase.icon), node('b', '', phase.label), node('span', '', stages.filter(stage => isDoneStage(stage.state)).length + '/' + stages.length));
      const grid = node('div', 'stage-grid');
      for (const stage of stages) grid.appendChild(stageCard(stage));
      add(group, head, grid);
      board.appendChild(group);
    }
    if (!progress.stages?.length) empty(board, 'No stages recorded', 'The run exists but no stage snapshot has been reported.');
  }
  if (run) {
    renderRunSummary(run, progress);
    renderRunGates(run, progress);
    renderRunCaps(run, progress);
    renderRunFeed(run);
  }
  renderResumePlan(run, plan);
}
function stageCard(stage) {
  const card = node('div', 'stage-card ' + (isDoneStage(stage.state) ? 'done' : stage.state === 'running' ? 'running' : isFailedStage(stage.state) ? 'failed' : 'queued'));
  const top = node('div', 'sc-top');
  add(top, icon(phaseKeyForStage(stage) === 'validate' ? 'check-circle' : phaseKeyForStage(stage) === 'review' ? 'flag' : 'play'), node('span', 'sc-tool', stage.tool || stage.id));
  card.appendChild(top);
  const description = node('div', 'sc-desc', stage.id + (stage.dependencies?.length ? ' · from ' + stage.dependencies.join(', ') : ' · from target'));
  card.appendChild(description);
  const counts = stage.job_states || {};
  const meta = node('div', 'sc-meta');
  add(meta, node('span', '', (stage.input_count ?? 0) + ' in'), node('span', '', (stage.output_count ?? 0) + ' out'), node('span', '', elapsed(stage.elapsed_seconds)));
  if (stage.max_targets) meta.appendChild(node('span', '', 'cap ' + stage.max_targets));
  if (stage.limited) meta.appendChild(tag('limited: kept ' + (stage.kept_count ?? 0) + ' of ' + (stage.available_count ?? 0), 'amber'));
  if (stage.lines_read !== undefined) {
    const accounting = [];
    if (stage.lines_observations) accounting.push(stage.lines_observations + ' repeat');
    if (stage.lines_generated) accounting.push(stage.lines_generated + ' generated');
    if (stage.lines_unaccounted) accounting.push(stage.lines_unaccounted + ' unaccounted');
    const lines = node('span', '', (stage.lines_read ?? 0) + ' lines · ' + (stage.lines_kept ?? 0) + ' kept · ' + (stage.parse_failed ?? 0) + ' parse failed' + (stage.lines_ignored ? ' · ' + stage.lines_ignored + ' ignored' : '') + (accounting.length ? ' · ' + accounting.join(' · ') : ''));
    if ((stage.unparsed_samples || []).length) lines.title = 'Unparsed samples: ' + stage.unparsed_samples.join(' | ');
    meta.appendChild(lines);
  }
  if (stage.dropped) {
    const reasons = Object.entries(stage.dropped_reasons || {}).map(([kind, count]) => String(kind).replace(/_/g, ' ') + ' ' + count).join(' · ');
    const dropped = node('span', '', stage.dropped + ' dropped');
    dropped.title = reasons ? 'Dropped records: ' + reasons : 'Records dropped before they became candidates.';
    meta.appendChild(dropped);
    for (const item of (stage.drop_details || []).slice(0, 4)) {
      const badge = tag(item.category + ' ' + item.count, { parse_failed: 'red', out_of_scope: 'blue', limit_full: 'amber', duplicate: '' }[item.category] || '');
      badge.title = item.reason + ' — ' + item.cause + '. Fix: ' + item.remediation;
      meta.appendChild(badge);
    }
  }
  add(card, meta);
  const bar = node('div', 'sc-bar');
  const fillBar = document.createElement('i');
  const total = Object.values(counts).reduce((sum, value) => sum + Number(value || 0), 0);
  const done = (counts.succeeded || 0) + (counts.failed || 0) + (counts.killed || 0);
  let percent = isDoneStage(stage.state) || isFailedStage(stage.state) ? 100 : stage.state === 'running' ? (total ? Math.round(done * 100 / total) : 45) : 0;
  if (stage.state === 'failed') percent = 100;
  fillBar.style.width = percent + '%';
  bar.appendChild(fillBar);
  card.appendChild(bar);
  const foot = node('div', 'sc-foot');
  const stateLabel = node('span', '', stage.state + (stage.reason ? ' · ' + stage.reason : ''));
  if ((stage.unparsed_samples || []).length) stateLabel.title = 'Unparsed samples: ' + stage.unparsed_samples.join(' | ');
  foot.appendChild(stateLabel);
  const job = (stage.jobs || []).map(id => state.jobs.find(item => item.id === id)).find(Boolean);
  if (job?.report) {
    foot.appendChild(action('Output', () => showOutput(job), { className: 'sm ghost' }));
  }
  const capped = (stage.jobs || []).map(id => state.jobs.find(item => item.id === id)).find(item => item?.output_capped);
  if (capped) {
    const badge = tag('output truncated', 'amber');
    badge.title = capped.reason || 'Output reached the total line cap.';
    foot.appendChild(badge);
  }
  card.appendChild(foot);
  return card;
}
function renderRunNotices(root, progress) {
  const repairs = progress.repairs || [];
  if (repairs.length) {
    const notice = node('div', 'notice amber section');
    notice.appendChild(node('b', '', repairs.length + ' stage(s) changed by Warden'));
    const list = node('ul', '');
    for (const repair of repairs) {
      const before = repair.before === undefined ? 'original' : repair.before;
      const after = repair.max_targets !== undefined ? 'max_targets ' + repair.max_targets : (repair.passive || 'repaired');
      const row = node('li', '', (repair.node || repair.tool || 'stage') + ' (' + (repair.tool || '') + '): ' + before + ' -> ' + after + ' — ' + (repair.reason || '') + (repair.requires_confirmation ? ' [attack tool: confirm]' : ''));
      list.appendChild(row);
    }
    notice.appendChild(list);
    root.appendChild(notice);
  }
  if ((progress.warnings || []).length) {
    const notice = node('div', 'notice amber section');
    notice.appendChild(node('b', '', progress.warnings.length + ' warning(s)'));
    notice.appendChild(node('div', '', progress.warnings.map(item => (item.node || '') + ': ' + (item.reason || '')).join(' · ')));
    root.appendChild(notice);
  }
  const capacity = progress.candidate_capacity;
  if (capacity && capacity.percent !== null && capacity.percent >= 80) {
    const notice = node('div', 'notice amber section');
    add(notice, node('b', '', 'Candidate store ' + capacity.percent + '% full'),
      node('span', '', ' (' + capacity.used + ' of ' + capacity.limit + '). Export or prune before the next run.'));
    notice.appendChild(action('Open reports', () => go('reports'), { className: 'sm' }));
    root.appendChild(notice);
  }
  const osint = progress.osint;
  if (osint) {
    const notice = node('div', 'notice section');
    const line = 'Background OSINT: ' + (osint.running ? 'running' : osint.state) + ', ' + (osint.queued || 0) + ' queued';
    const hostLimit = osint.limits?.max_hosts ? osint.limits.max_hosts : 'unlimited';
    const timeLimit = osint.limits?.max_seconds ? osint.limits.max_seconds + ' s' : 'unlimited';
    add(notice, node('b', '', line),
      node('span', '', ' · ' + (osint.hosts || 0) + ' host(s), ' + (osint.pages || 0) + ' page(s), limits ' + hostLimit + ' hosts / ' + timeLimit));
    if (osint.running || osint.auto) {
      notice.appendChild(action('Stop OSINT', () => perform(null, 'osint-stop'), { className: 'sm danger' }));
    }
    root.appendChild(notice);
  }
}
function renderRunSummary(run, progress) {
  const root = clear('run-detail-summary');
  if (!root) return;
  if (!progress) {
    empty(root, 'No summary yet', 'Wait for stage state.');
    return;
  }
  const percent = Math.max(0, Math.min(100, Math.round(progress.stage_completion_percent ?? 0)));
  const flex = node('div', 'summary-flex');
  const ring = node('div', 'progress-ring');
  ring.style.setProperty('--p', percent);
  const inner = node('div', 'inner');
  add(inner, node('b', '', percent + '%'), node('span', '', 'terminal'));
  ring.appendChild(inner);
  const grid = node('div', 'summary-grid');
  for (const [label, value] of [
    ['Stages', (progress.stages_completed ?? 0) + '/' + (progress.stages_total ?? 0)],
    ['Jobs', progress.jobs_total ?? 0],
    ['Candidates', progress.candidates ?? 0],
    ['Lines read', progress.lines_read ?? 0],
    ['Kept', progress.lines_kept ?? 0],
    ['Repeat sightings', progress.lines_observations ?? 0],
    ['Generated names', progress.lines_generated ?? 0],
    ['Unaccounted lines', progress.lines_unaccounted ?? 0],
    ['Parse failed', progress.parse_failed ?? 0],
    ['Ignored expected lines', progress.lines_ignored ?? 0],
    ['Elapsed', elapsed(progress.elapsed_seconds)]
  ]) {
    const box = node('div');
    add(box, node('span', '', label), node('b', '', value));
    grid.appendChild(box);
  }
  add(flex, ring, grid);
  root.appendChild(flex);
  root.appendChild(node('p', 'muted tiny section', progress.note || 'Stage completion is orchestration progress, not requests or packets scanned.'));
  const drops = Object.entries(progress.dropped_reasons || {});
  if (progress.dropped) {
    root.appendChild(node('p', 'muted tiny section', 'Dropped records: ' + (drops.length
      ? drops.map(([kind, count]) => String(kind).replace(/_/g, ' ') + ' ' + count).join(' · ')
      : String(progress.dropped))));
  }
  for (const item of (progress.drop_details || []).slice(0, 8)) {
    root.appendChild(node('p', 'muted tiny section',
      'Drop [' + item.category + '] ' + item.reason + ' × ' + item.count + ' — ' + item.cause + '. Fix: ' + item.remediation));
  }
  const states = node('div', 'kv section');
  for (const [state, count] of Object.entries(progress.job_states || {})) {
    const row = node('div');
    add(row, node('span', '', state), node('b', '', count));
    states.appendChild(row);
  }
  if (Object.keys(progress.job_states || {}).length) root.appendChild(states);
  if ($('run-detail-state')) setText('run-detail-state', runVerdict(run));
}
function renderRunGates(run, progress) {
  const root = clear('run-detail-gates');
  if (!root) return;
  const tools = new Set((progress?.stages || []).map(stage => stage.tool).filter(Boolean));
  const missing = [...tools].filter(name => {
    if (name === 'url-triage') return false;
    const tool = state.readiness.find(item => item.tool === name);
    return tool ? !tool.ready : false;
  });
  const gates = [
    [state.status?.scope_enforced ? 'check' : 'alert', state.status?.scope_enforced ? 'Scope enforced' : 'Scope not enforced', state.status?.scope_enforced ? 'daemon' : 'check', state.status?.scope_enforced ? 'ok' : 'warn'],
    [missing.length ? 'alert' : 'check', missing.length ? missing.length + ' stage tool(s) blocked' : 'Stage tools ready', missing.slice(0, 2).join(', ') || 'all ready', missing.length ? 'warn' : 'ok'],
    ['check', 'Manual verification required', 'candidate → proof', 'ok'],
    ['shield', 'No automatic exploitation', 'separate approval', 'ok']
  ];
  for (const [iconName, label, value, tone] of gates) {
    const row = node('div', 'gate ' + (tone === 'warn' ? 'warn' : ''));
    add(row, icon(iconName), node('span', '', label), node('span', '', value));
    root.appendChild(row);
  }
}
function renderRunCaps(run, progress) {
  const root = clear('run-detail-caps');
  if (!root) return;
  const caps = node('div', 'caps');
  const entries = [
    ['Target', run?.target || '—'],
    ['Max hosts', run?.max_hosts || state.status?.limits?.max_hosts || 'unlimited'],
    ['Output cap', state.status?.output_line_cap ?? 'unlimited'],
    ['Scope rules', (state.status?.scope_rules || []).length],
    ['Stages', progress?.stages_total ?? run?.node_count ?? 0]
  ];
  for (const [label, value] of entries) {
    const box = node('div');
    add(box, node('span', '', label), node('b', '', value));
    caps.appendChild(box);
  }
  root.appendChild(caps);
  if (state.status?.scope_rules?.length) root.appendChild(node('p', 'muted tiny', state.status.scope_rules[0]));
}
function renderRunFeed(run) {
  const root = clear('run-detail-feed');
  if (!root) return;
  const rows = state.events.filter(event => event.run === run.id).slice(-6).reverse();
  if (!rows.length) {
    empty(root, 'No run events', 'Stage and job events appear here as the daemon reports them.');
    return;
  }
  const feed = node('div', 'feed');
  for (const event of rows) {
    const item = node('div', 'feed-item');
    const copy = node('div', 'feed-copy');
    add(copy, node('b', '', event.kind || 'event'), node('span', '', timeValue(event.time) + (event.stage ? ' · ' + event.stage : '')));
    add(item, node('span', 'feed-dot'), copy);
    feed.appendChild(item);
  }
  root.appendChild(feed);
}
function renderResumePlan(run, plan) {
  const root = clear('run-detail-resume');
  if (!root) return;
  if (!plan) {
    if (state.resumePlanError) empty(root, 'Resume plan unavailable', state.resumePlanError);
    else empty(root, 'No resume plan', 'Checkpointing was not enabled for this run. The scheduler Resume button does not reconstruct durable work.');
    return;
  }
  const summary = node('div', 'summary-grid');
  for (const [label, value] of [
    ['Resumable', plan.resumable ? 'yes' : 'no'],
    ['Restarts', plan.launch_count ?? 0],
    ['Blocked', plan.blocked_count ?? 0]
  ]) {
    const box = node('div');
    add(box, node('span', '', label), node('b', '', value));
    summary.appendChild(box);
  }
  root.appendChild(summary);
  root.appendChild(node('p', 'muted tiny section',
    'Auto-resume off · explicit confirmation required. Successful stages are preserved; failed and blocked stages rerun with a fresh deadline.'));
  if (plan.budget_seconds != null) {
    const tone = plan.fits_budget === true ? 'ok' : plan.fits_budget === false ? 'bad' : 'warn';
    const verdict = plan.fits_budget === true ? 'fits the fresh budget'
      : plan.fits_budget === false ? 'cannot finish within the fresh budget'
        : 'fresh-budget fit is uncertain';
    const missing = (plan.unestimated_nodes || []).length;
    root.appendChild(node('p', 'tiny section ' + tone,
      'Fresh budget ' + plan.budget_seconds + 's · ' + (plan.estimated_seconds ?? 0) + 's serial estimate · '
      + (plan.critical_path_seconds ?? 0) + 's critical path · ' + verdict
      + (plan.estimate_samples ? ' from ' + plan.estimate_samples + ' prior stage sample(s)' : ' (no runtime history)')
      + (missing ? '; ' + missing + ' stage(s) without history' : '') + '.'));
  }
  if (plan.resumable && plan.kind === 'pipeline') {
    root.appendChild(node('p', 'muted tiny section',
      'Every pending stage input launches; there is no run-wide job budget.'));
    root.appendChild(action('Resume with fresh budget', () => perform(result => {
      if (result && result.id) go('runs/' + result.id);
    }, 'resume-run', { run: plan.run_id || run?.id, fresh_budget: true }), { className: 'primary sm section' }));
  }
  if (plan.scope_changed) root.appendChild(node('p', 'bad tiny', 'Scope fingerprint changed since this run was checkpointed.'));
  if (plan.deadline_expired) root.appendChild(node('p', 'warn tiny', 'Original deadline expired; the resume action starts a fresh budget.'));
  if (run && run.state && run.state !== plan.state) root.appendChild(node('p', 'muted tiny', 'Live run state: ' + run.state + '.'));
  if (plan.blockers?.length) {
    const blockers = node('div', 'section');
    blockers.appendChild(node('b', 'tiny', 'Blockers'));
    const list = node('ul', 'plain-list');
    for (const blocker of plan.blockers) list.appendChild(node('li', 'bad tiny', blocker));
    blockers.appendChild(list);
    root.appendChild(blockers);
  }
  const nodes = Array.isArray(plan.nodes) ? plan.nodes : [];
  if (!nodes.length) {
    root.appendChild(node('p', 'muted tiny section', 'No durable nodes were recorded for this plan.'));
    return;
  }
  const feed = node('div', 'feed section');
  for (const entry of nodes) {
    const item = node('div', 'feed-item');
    const copy = node('div', 'feed-copy');
    const head = node('div', 'plan-head');
    const estimate = entry.action === 'restart'
      ? (entry.estimated_seconds != null ? ' · ~' + entry.estimated_seconds + 's' : ' · no estimate') : '';
    add(head, node('b', '', entry.node_id), tag(entry.action, entry.action === 'restart' ? 'amber' : entry.action === 'blocked' ? 'red' : 'green'),
      node('span', 'muted tiny', ' · ' + (entry.state || 'unknown') + ' · ' + (entry.resume_mode || 'restart') + estimate));
    if (entry.inputs_truncated) {
      add(head, tag((entry.inputs || []).length + ' of ' + entry.input_count + ' inputs', 'amber'));
    }
    if (entry.jobs_truncated) {
      add(head, tag((entry.jobs || []).length + ' of ' + entry.job_count + ' jobs', 'amber'));
    }
    copy.appendChild(head);
    if (entry.reason) copy.appendChild(node('p', 'muted tiny', entry.reason));
    const pending = (entry.inputs || []).filter(input => ['pending', 'running', 'interrupted'].includes(input.status) || input.action === 'restart');
    for (const input of pending) {
      const row = node('div', 'plan-input');
      add(row, tag(input.action, input.action === 'restart' ? 'amber' : input.action === 'blocked' ? 'red' : 'green'),
        node('span', 'mono', input.status || 'unknown'), node('span', 'mono', input.value || ''));
      if (input.reason) row.appendChild(node('span', 'bad tiny', input.reason));
      copy.appendChild(row);
    }
    if (!pending.length && entry.jobs?.length) {
      for (const job of entry.jobs) {
        copy.appendChild(node('p', 'muted tiny mono', job.job_id + ' · ' + (job.state || 'unknown') + ' · ' + (job.mode || 'skip')));
      }
    }
    add(item, node('span', 'feed-dot'), copy);
    feed.appendChild(item);
  }
  root.appendChild(feed);
}
function renderJobs() {
  const summary = clear('job-summary');
  const running = state.status?.running_jobs ?? state.jobs.filter(job => job.state === 'running').length;
  const queued = state.status?.queued_jobs ?? state.jobs.filter(job => job.state === 'queued').length;
  if (summary) {
    metric(summary, 'Jobs', state.jobs.length, 'in view');
    metric(summary, 'Active', Number(running) + Number(queued), running + ' running · ' + queued + ' queued');
    metric(summary, 'Failed', state.jobs.filter(job => job.state === 'failed').length, 'in view');
    metric(summary, 'Candidates', state.jobs.reduce((count, job) => count + Number(job.candidates || 0), 0), 'in view');
  }
  const dropFilter = $('jobs-drop-filter')?.value || '';
  const shownJobs = state.jobs.filter(job => !dropFilter || Object.prototype.hasOwnProperty.call(job.drop_categories || {}, dropFilter));
  fill('jobs', shownJobs, (tr, job) => {
    cell(tr, job.id, 'mono'); cell(tr, job.pid || job.last_pid || '—'); cell(tr, job.tool); cell(tr, job.target, 'mono');
    const stateText = (job.output_capped ? (job.state || 'unknown') + ' · output truncated' : (job.state || 'unknown'))
      + (job.lines !== undefined ? ' · ' + job.lines + ' lines' : '') + (job.parse_failed ? ' · ' + job.parse_failed + ' parse failed' : '');
    const stateCell = cell(tr, stateText, job.output_capped ? 'warn' : job.state === 'succeeded' ? 'ok' : ['failed', 'killed'].includes(job.state) ? 'bad' : '');
    if (job.output_capped) stateCell.title = job.reason || 'Output reached the total line cap.';
    const details = job.drop_details || [];
    const dropCell = cell(tr, details.length ? details.map(item => item.category + ' ' + item.count).join(' · ') : (job.dropped ? job.dropped + ' dropped' : '—'), details.some(item => item.category === 'parse_failed') ? 'bad' : '');
    if (details.length) dropCell.title = details.map(item => '[' + item.category + '] ' + item.reason + ' × ' + item.count + ' — ' + item.cause + '. Fix: ' + item.remediation).join('\n');
    cell(tr, job.candidates); cell(tr, job.requests_sent);
    if(job.report)button(tr,'Output',()=>showOutput(job));
    else if(job.raw_output)button(tr,'Raw NDJSON',()=>message('Raw NDJSON: ' + job.raw_output, true));
    else cell(tr,'—');
    if (['running', 'queued'].includes(job.state)) button(tr, 'Stop', () => perform(null, 'stop-job', { job: job.id }), 'danger');
    else if (['failed', 'quarantined'].includes(job.state)) button(tr, 'Fix', () => perform(null, 'fix', { job: job.id }));
    else cell(tr, '');
  }, 'No jobs yet.');
  setText('jobs-note', state.jobs.length + ' job(s) in view; running jobs are shown first. Use the state filter to narrow queued or finished work. Output is the full captured tool report and can contain secrets; large reports are paged. Raw NDJSON is shown only when the launch asked to keep it.');
}
function renderSchedules() {
  fill('wf-schedules-rows', state.schedules, (row, schedule) => {
    cell(row, schedule.name || schedule.id, 'mono');
    cell(row, schedule.target, 'mono');
    cell(row, schedule.interval + 's');
    const stateCell = cell(row, '', '');
    stateCell.appendChild(tag(schedule.state, statusTone(schedule.state)));
    cell(row, schedule.last_run ? timeValue(schedule.last_run) : schedule.last_state || 'never', 'muted');
    const diff = schedule.last_diff || {};
    cell(row, diff.added === undefined ? 'baseline' : '+' + diff.added + ' / -' + diff.removed + (diff.changed ? ' / ~' + diff.changed : ''),
      diff.added || diff.changed ? 'warn' : 'muted');
    cell(row, '');
    if (schedule.state === 'running') {
      row.lastChild.appendChild(action('Stop', () => perform(null, 'pipeline-unschedule', { schedule: schedule.id }), { className: 'sm danger' }));
    }
  }, 'No recurring workflows.');
  setText('wf-schedule-note', state.schedules.length
    ? state.schedules.length + ' recurring workflow(s). +new / -removed are value-set changes; ~changed are same-URL body-hash, ASN or WAF changes when HTTPX output is enabled.'
    : 'No recurring workflows loaded. Use Schedule in the builder to create one; schedules are scoped to the selected daemon and disappear when it stops.');
  renderPresetOptions();
}
function renderMonitors() {
  fill('monitors', state.monitors, (row, monitor) => {
    cell(row, monitor.tool);
    cell(row, monitor.target, 'mono');
    cell(row, monitor.interval + 's');
    const diff = monitor.last_diff || {};
    cell(row, diff.added === undefined ? 'baseline' : '+' + diff.added + ' / -' + diff.removed + (diff.changed ? ' / ~' + diff.changed : ''));
    cell(row, '');
    if (monitor.state === 'running') row.lastChild.appendChild(action('Stop', () => perform(null, 'monitor-stop', { monitor: monitor.id }), { className: 'sm danger' }));
    else row.lastChild.appendChild(tag(monitor.state || 'idle', statusTone(monitor.state)));
  }, 'No monitors.');
  setText('monitor-note', state.monitors.length + ' single-tool recurring probe(s). Each tick rechecks scope and readiness.');
}
function renderReview() {
  const review = currentReview();
  const summary = clear('review-summary');
  if (summary) {
    const findingCandidates = findingRows().filter(candidate => !(candidate.verified || candidate.proof)).length;
    metric(summary, 'Prompts', review.total, 'manual buckets');
    metric(summary, 'Buckets', Object.values(review.counts).filter(Boolean).length, 'with matches');
    metric(summary, 'Finding candidates', findingCandidates, 'unverified');
    metric(summary, 'Scope', state.status?.scope_enforced ? 'enforced' : 'check', 'daemon', state.status?.scope_enforced ? 'ok' : 'warn');
  }
  const chips = clear('review-buckets');
  if (chips) {
    const all = document.createElement('button');
    all.type = 'button';
    all.className = 'chip ' + (state.reviewBucket === 'all' ? 'active' : '');
    add(all, 'All ', node('b', '', review.total));
    all.addEventListener('click', safely(() => {
      state.reviewBucket = 'all';
      history.replaceState(null, '', '#/review');
      renderReview();
    }));
    chips.appendChild(all);
    for (const bucket of MANUAL_BUCKETS) {
      const count = review.counts[bucket] || 0;
      if (!count) continue;
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'chip ' + (state.reviewBucket === bucket ? 'active' : '');
      add(chip, state.paramCatalog?.categories?.[bucket]?.label || BUCKET_FALLBACK[bucket], ' ', node('b', '', count));
      chip.addEventListener('click', safely(() => {
        state.reviewBucket = bucket;
        history.replaceState(null, '', '#/review?bucket=' + bucket);
        renderReview();
      }));
      chips.appendChild(chip);
    }
  }
  const rows = review.rows.filter(row => state.reviewBucket === 'all' || row.bucket === state.reviewBucket);
  fill('review-rows', rows, (row, item) => {
    cell(row, '', '').appendChild(tag(item.label, 'amber'));
    cell(row, item.url, 'mono');
    cell(row, item.param, 'muted mono');
    cell(row, item.source, 'muted');
    cell(row, item.scope, item.scope === 'in-scope' ? 'ok' : 'warn');
    cell(row, '', '');
    row.lastChild.appendChild(action('Open', () => openEndpoint(item.url), { className: 'sm', icon: 'external' }));
    const index = candidateIndex(item.url);
    if (index !== null) row.lastChild.appendChild(action('Handoff', () => perform(null, 'candidate-handoff', { index }), { className: 'sm' }));
  }, 'No parameter-bucket prompts in this view.');
  setText('review-note', review.total
    ? review.total + ' prompt(s), one per parameter name. A bucket match is a routing hint; access control, injection and redirect behavior have not been tested unless separate evidence says so.'
    : 'A bucket match is a routing hint. Access control, injection and redirect behavior have not been tested unless a separate validator or operator evidence says so.');
}
function renderValidators() {
  renderValidatorTools();
  const candidates = findingRows();
  const verified = candidates.filter(candidate => candidate.verified || candidate.proof);
  const groups = new Set(candidates.map(candidate => candidate.finding_id).filter(Boolean)).size;
  const summary = clear('validator-summary');
  if (summary) {
    metric(summary, 'Adapters', state.readiness.filter(tool => VALIDATOR_TOOLS.includes(tool.tool) && tool.ready).length + '/' + VALIDATOR_TOOLS.length, 'ready');
    metric(summary, 'Candidates', candidates.length, 'finding candidates');
    metric(summary, 'Groups', groups, 'canonical findings');
    metric(summary, 'Verified', verified.length, 'manual proof', verified.length ? 'ok' : 'muted');
  }
  fill('validator-candidates', candidates, (row, candidate) => {
    cell(row, candidateDisplay(candidate), 'mono');
    findingColumns(row, candidate);
    cell(row, candidate.tool || '—');
    const stateCell = cell(row, '', '');
    const verification = candidate.verified || candidate.proof ? 'verified' : (candidate.verification_state || 'unverified');
    stateCell.appendChild(tag(verification, candidate.verified ? 'green' : 'amber'));
    if (candidate.confidence) stateCell.appendChild(tag('confidence: ' + candidate.confidence, candidate.confidence === 'high' ? 'green' : 'muted'));
    if (candidate.manual_verification_required) stateCell.appendChild(tag('manual review', 'amber'));
    if (candidate.triage?.state && candidate.triage.state !== 'new') stateCell.appendChild(tag(candidate.triage.state, 'amber'));
    if (candidate.provenance?.origin === 'restored') stateCell.appendChild(tag('restored', 'blue'));
    cell(row, candidate.proof || '—', 'muted');
    cell(row, '', '');
    if (!candidate.verified) {
      row.lastChild.appendChild(action('Verify', () => {
        const proof = prompt('Manual verification proof reference');
        if (proof && proof.trim()) return perform(null, 'candidate-verify', { index: candidate.index, proof: proof.trim() });
      }, { className: 'sm', icon: 'check' }));
    }
    row.lastChild.appendChild(action('Triage', () => {
      const current = candidate.triage?.state || 'new';
      const next = (prompt('Triage state: ' + TRIAGE_STATES.join(', '), current) || '').trim();
      if (!next || !TRIAGE_STATES.includes(next)) return;
      let note = candidate.triage?.note || '';
      if (['accepted', 'rejected', 'duplicate'].includes(next)) {
        note = prompt('Triage note (required for ' + next + ')', note) || '';
        if (!note.trim()) return;
      }
      return perform(null, 'candidate-triage', { index: candidate.index, state: next, note: note });
    }, { className: 'sm' }));
    if (/^https?:\/\//i.test(text(candidate.value))) row.lastChild.appendChild(action('Open', () => openEndpoint(candidate.value), { className: 'sm' }));
  }, 'No unverified finding candidates.');
  setText('validator-note', state.readiness.length
    ? state.readiness.filter(tool => VALIDATOR_TOOLS.includes(tool.tool) && tool.ready).length + ' of ' + VALIDATOR_TOOLS.length + ' validation adapters ready. Adapters never auto-confirm a finding.'
    : 'Candidate-testing readiness from the selected daemon.');
}
function renderFindings() {
  const candidates = findingRows();
  const verified = candidates.filter(candidate => candidate.verified || candidate.proof);
  const unreviewed = candidates.filter(candidate => !(candidate.verified || candidate.proof));
  const summary = clear('findings-summary');
  if (summary) {
    metric(summary, 'Evidence', state.evidence.length, state.evidenceLoaded ? 'captured records' : 'not loaded');
    metric(summary, 'Verified', verified.length, 'manual proof');
    metric(summary, 'Candidates', candidates.length, 'finding candidates');
    metric(summary, 'Coverage', state.coverageLoaded ? (state.coverage?.count ?? 0) : '—', 'categories');
  }
  fill('finding-rows', unreviewed, (row, candidate) => {
    cell(row, candidateDisplay(candidate), 'mono');
    findingColumns(row, candidate);
    const source = cell(row, candidate.tool || '—', 'muted');
    if (candidate.triage?.state) source.appendChild(tag(candidate.triage.state, 'amber'));
    if (candidate.confidence) source.appendChild(tag('confidence: ' + candidate.confidence, candidate.confidence === 'high' ? 'green' : 'muted'));
    if (candidate.manual_verification_required) source.appendChild(tag('manual review', 'amber'));
    if (candidate.provenance?.origin === 'restored') source.appendChild(tag('restored', 'blue'));
  }, 'No unreviewed finding candidates.');
  fill('verified-rows', verified, (row, candidate) => {
    cell(row, candidateDisplay(candidate), 'mono');
    findingColumns(row, candidate);
    const source = cell(row, candidate.tool || '—', 'muted');
    if (candidate.triage?.state) source.appendChild(tag(candidate.triage.state, 'amber'));
    if (candidate.provenance?.origin === 'restored') source.appendChild(tag('restored', 'blue'));
    cell(row, candidate.proof || '—', 'muted');
  }, 'No verified candidates. Evidence stays a candidate until an operator supplies proof.');
  if (!state.evidenceLoaded) {
    fill('evidence-rows', [], () => {}, 'Evidence not loaded. Press Load evidence.');
    setText('findings-evidence-note', 'Evidence is loaded on request; select a job filter to narrow it.');
  }
  setText('findings-note', 'Evidence and tool output remain candidates until an operator supplies verification proof. Nothing here is promoted automatically.');
}
async function loadEvidence() {
  const job = $('evidence-job')?.value.trim();
  const data = await get('/api/evidence' + (job ? '?job=' + encodeURIComponent(job) : ''));
  state.evidence = Array.isArray(data) ? data : (data.rows || data.records || []);
  state.evidenceLoaded = true;
  fill('evidence-rows', state.evidence, (row, item) => {
    cell(row, item.id, 'mono');
    cell(row, item.job || '—', 'muted mono');
    cell(row, item.url || item.kind || item.method || '—', 'mono');
    const status = cell(row, '', '');
    status.appendChild(tag(item.status || 'captured', statusTone(item.status)));
    cell(row, '', '');
    row.lastChild.appendChild(action('View', () => loadEvidenceItem(item.id), { className: 'sm' }));
  }, 'No captured evidence.');
  setText('findings-evidence-note', state.evidence.length + ' evidence record(s)' + (job ? ' for job ' + job : '') + '. Values are redacted by the daemon.');
  renderFindings();
}
async function loadEvidenceItem(id) {
  const data = await get('/api/evidence-item?id=' + encodeURIComponent(id));
  const detail = $('evidence-detail');
  if (detail) detail.textContent = pretty(data);
  report(data, 'evidence ' + id);
  setDrawer(true);
}
async function ensureEvidence() {
  if (!state.evidenceLoaded) await loadEvidence().catch(error => {
    if (!(error instanceof StaleResponse)) setText('findings-evidence-note', error.message || text(error));
  });
}
async function loadCoverage(force = false) {
  const target = $('coverage-target')?.value.trim() || '';
  if (state.coverageLoaded && !force && !target) return;
  const data = await get('/api/coverage' + (target ? '?target=' + encodeURIComponent(target) : ''));
  state.coverage = data;
  state.coverageLoaded = true;
  renderCoverage();
}
async function ensureCoverage() {
  if (!state.coverageLoaded) await loadCoverage().catch(error => {
    if (!(error instanceof StaleResponse)) setText('coverage-note', error.message || text(error));
  });
}
function renderCoverage() {
  if ($('coverage-mark-number') && !$('coverage-mark-number').value) $('coverage-mark-number').value = '1';
  const data = state.coverage;
  const summary = clear('coverage-summary');
  if (summary) {
    const rows = data?.categories || [];
    metric(summary, 'Categories', data?.count ?? rows.length, 'v32 test areas');
    metric(summary, 'Verified', rows.filter(row => row.status === 'verified').length, 'manual proof');
    metric(summary, 'Clean', rows.filter(row => row.status === 'tested-clean').length, 'tested');
    metric(summary, 'Open', rows.filter(row => !['verified', 'tested-clean', 'not-applicable'].includes(row.status)).length, 'candidate / attempted');
    metric(summary, 'Targets', (data?.targets || []).length, 'in workspace');
  }
  fill('coverage-rows', data?.categories || [], (row, item) => {
    cell(row, item.number, 'muted mono');
    cell(row, item.title || item.label);
    cell(row, item.severity || '—', 'muted');
    const status = cell(row, '', '');
    status.appendChild(tag(item.status || 'not-run', statusTone(item.status)));
  }, 'No coverage rows loaded.');
  setText('coverage-note', data
    ? (data.count ?? (data.categories || []).length) + ' category row(s) · ' + (data.target ? 'target ' + data.target : 'all targets') + (data.automatic_is_partial ? ' · automatic marks are partial evidence' : '')
    : 'No coverage loaded. Choose a target or load the workspace view.');
}
function renderReports() {
  const summary = clear('report-summary');
  if (summary) {
    metric(summary, 'Candidates', state.candidates.length, 'exportable');
    metric(summary, 'Runs', state.runs.length, 'in workspace');
    metric(summary, 'Evidence', state.evidenceLoaded ? state.evidence.length : '—', 'loaded');
    metric(summary, 'Mode', state.status?.native_mode ? 'native' : 'metered', 'daemon');
  }
  setText('report-note', 'Action results and paths appear in the Activity drawer.');
  const selected = state.query.get('run');
  if (selected && $('d-run') && !$('d-run').value) $('d-run').value = selected;
}
function renderSettings() {
  const status = state.status;
  const summary = clear('settings-summary');
  if (summary) {
    metric(summary, 'Connection', status ? 'connected' : 'offline', 'loopback', status ? 'ok' : 'bad');
    metric(summary, 'Instance', status?.instance?.slice(0, 8) || '—', 'daemon');
    metric(summary, 'Jobs', status?.jobs ?? state.jobs.length, 'loaded');
    metric(summary, 'Candidates', status?.candidates ?? state.candidates.length, 'observed');
  }
  const capabilities = clear('settings-capabilities');
  if (capabilities) {
    const values = status?.capabilities || {};
    if (!Object.keys(values).length) empty(capabilities, 'No capabilities reported', 'The selected daemon did not advertise a capability map.');
    else for (const [key, value] of Object.entries(values)) {
      const row = node('div');
      add(row, node('span', '', key.replaceAll('_', ' ')), node('b', '', typeof value === 'boolean' ? (value ? 'yes' : 'no') : Array.isArray(value) ? value.join(', ') : text(value)));
      capabilities.appendChild(row);
    }
  }
  const environment = clear('settings-environment');
  if (environment) {
    const payload = {
      workspace: state.selectedWorkspace || null,
      native_mode: status?.native_mode ?? null,
      paused: status?.paused ?? null,
      closing: status?.closing ?? null,
      scope_enforced: status?.scope_enforced ?? null,
      scope_warnings: status?.scope_warnings || [],
      limits: status?.limits || {},
      protocol: status?.protocol || {},
      capabilities: status?.capabilities || {}
    };
    environment.textContent = pretty(payload);
  }
  const profiles = Number(status?.profiles || 0);
  const storage = Array.isArray(status?.key_storage) ? status.key_storage : [];
  setText('settings-profile-note', profiles + ' auth profile(s) configured. Header values are never displayed.');
  setText('settings-key-note', storage.length
    ? 'Stored key(s): ' + storage.map(item => item.name).join(', ') + '. Values are never displayed.'
    : 'No provider keys stored in this session.');
  const notifications = status?.notifications || {};
  setText('settings-notify-note', (notifications.enabled ? 'Enabled' : 'Disabled')
    + ' · sent ' + (notifications.sent || 0) + ' · queued ' + (notifications.queued || 0)
    + ' · failed ' + (notifications.failed || 0));
  setText('settings-note', 'No credentials are displayed. Saved defaults and presets are stored in the operator’s private Warden data root.');
}
function showOutput(job, offset = 0) {
  if (!job) return;
  return get('/api/job-output?job=' + encodeURIComponent(job.id) + '&offset=' + offset).then(data => {
    outputJob = job;
    outputNext = data.next_offset ?? offset;
    setText('output-title', (job.tool || 'Job') + ' · ' + job.id);
    setText('out-meta', job.id + ' · offset ' + offset + ' · ' + Number(data.total_bytes ?? data.bytes ?? 0) + ' bytes' + (data.has_more ? ' · more available' : ' · complete'));
    setText('out', String(data.text || '').replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '') || ((job.state === 'succeeded' && Number(data.bytes || data.total_bytes || 0) === 0) ? 'Tool finished with exit code ' + (job.returncode ?? 0) + ' and wrote no output.' : '(no captured output)'));
    if ($('out-next')) $('out-next').disabled = !data.has_more;
    openDialog('output-dialog');
  });
}
function rememberTool() {
  if (!selectedTool) return;
  const values = {};
  for (const name of Object.keys(toolMetadata)) {
    const item = $('tool-option-' + name);
    if (item) values[name] = item.value;
  }
  toolDrafts.set(selectedTool, { values, native: $('a-native').value, advanced: $('a-options').value });
}
function applyToolDefaults(savedOptions) {
  const saved = { ...(savedOptions || {}) };
  for (const [name, meta] of Object.entries(toolMetadata)) {
    const item = $('tool-option-' + name);
    if (!item) continue;
    if (Object.prototype.hasOwnProperty.call(saved, name)) {
      item.value = meta.kind === 'bool' ? String(saved[name] === true) : String(saved[name]);
      delete saved[name];
    } else {
      item.value = '';
    }
  }
  let prefix = null;
  if (Object.prototype.hasOwnProperty.call(saved, 'prefix_flags')) prefix = saved.prefix_flags;
  else if (Object.prototype.hasOwnProperty.call(saved, 'native_args')) prefix = saved.native_args;
  delete saved.prefix_flags;
  delete saved.native_args;
  $('a-native').value = String(prefix === null ? toolDefaultPrefix : (prefix ?? ''));
  $('a-options').value = JSON.stringify(saved, null, 2);
}
function wordlistField() {
  return $('tool-option-' + 'wordlist');
}
function setPinnedPrefixNote() {
  const note = $('prefix-managed');
  if (!note) return;
  const fixed = toolPinnedPrefix.trim();
  note.hidden = !fixed;
  note.textContent = fixed ? 'Warden-managed flags (not editable): ' + fixed : '';
}
function setWordlistPrompt(tool) {
  const field = wordlistField();
  if (!DIRECTORY_BRUTEFORCE_TOOLS.has(tool) || !field) return false;
  field.placeholder = 'Full path to wordlist (required; saved for this tool)';
  if (!field.value.trim()) {
    setText('schema-note', 'Enter the wordlist file path for ' + tool + '. Warden saves it for this tool until you change it.');
    if ($('tool-launch-dialog')?.open) field.focus();
    return true;
  }
  setText('schema-note', 'Structured controls for ' + tool + '. Wordlist: ' + field.value.trim() + ' (editable; change saves it for this tool).');
  return false;
}
function schemaToolNames() {
  return new Set((state.readiness || [])
    .filter(row => row && row.launch_command === 'run')
    .map(row => text(row.tool)));
}
async function loadSchema(options = {}) {
  const tool = $('a-tool').value.trim();
  if (tool && !schemaToolNames().has(tool)) {
    if (options.quiet) {
      setText('schema-note', 'Choose a tool from the daemon list to load this workspace’s controls.');
      return;
    }
    throw new Error('Unknown tool: ' + tool);
  }
  const serial = ++schemaSerial;
  if (tool === selectedTool && Object.keys(toolMetadata).length) return;
  rememberTool();
  selectedTool = tool;
  toolDefaultPrefix = '';
  toolPinnedPrefix = '';
  setPinnedPrefixNote();
  toolMetadata = {};
  $('tool-form').replaceChildren();
  const draft = toolDrafts.get(tool);
  $('a-native').value = draft?.native || '';
  $('a-options').value = draft?.advanced || '{}';
  if (!tool) {
    setText('schema-note', 'Choose a tool to load its structured controls.');
    return;
  }
  setText('schema-note', 'Loading controls for ' + tool + '…');
  const [data, savedData] = await Promise.all([
    get('/api/tool-schema?tool=' + encodeURIComponent(tool)),
    get('/api/tool-defaults?tool=' + encodeURIComponent(tool)).catch(() => ({ options: {} }))
  ]);
  if (serial !== schemaSerial || tool !== $('a-tool').value.trim()) return;
  const metadata = data.options || data.schema || {};
  const defaults = data.defaults || {};
  toolDefaultPrefix = String(data.default_prefix_flags ?? savedData.default_prefix_flags ?? '');
  toolPinnedPrefix = String(data.pinned_prefix_flags ?? savedData.pinned_prefix_flags ?? '');
  setPinnedPrefixNote();
  toolMetadata = metadata;
  for (const [name, meta] of Object.entries(metadata)) {
    if (['native_args', 'timeout'].includes(name)) continue;
    const label = document.createElement('label');
    label.className = 'field';
    label.textContent = meta.label || name;
    let item;
    if (meta.kind === 'bool' || meta.kind === 'choice') {
      item = document.createElement('select');
      const blank = document.createElement('option');
      blank.value = '';
      blank.textContent = defaults[name] === undefined ? 'Use daemon default' : 'Default: ' + text(defaults[name]);
      item.appendChild(blank);
      const choices = meta.kind === 'bool' ? [['true', 'Yes'], ['false', 'No']] : (meta.choices || []).map(value => [value, value]);
      for (const [value, title] of choices) {
        const option = document.createElement('option');
        option.value = value;
        option.textContent = title;
        item.appendChild(option);
      }
    } else {
      item = document.createElement(name === 'exact_args' || name === 'input_value' ? 'textarea' : 'input');
      if (meta.kind === 'int') {
        item.type = 'number';
        item.step = '1';
        if (meta.minimum !== null && meta.minimum !== undefined) item.min = meta.minimum;
        if (meta.maximum !== null && meta.maximum !== undefined) item.max = meta.maximum;
      }
      if (defaults[name] !== undefined) item.placeholder = 'Default: ' + text(defaults[name]);
      item.autocomplete = 'off';
    }
    item.id = 'tool-option-' + name;
    item.dataset.option = name;
    if (item.tagName === 'TEXTAREA') label.classList.add('wide');
    if (draft?.values && name in draft.values) item.value = draft.values[name];
    label.appendChild(item);
    if (meta.help || meta.required) {
      const help = document.createElement('span');
      help.className = 'option-help';
      help.textContent = (meta.required ? 'Required by standard form. ' : '') + (meta.help || '');
      label.appendChild(help);
    }
    $('tool-form').appendChild(label);
  }
  if (!draft) applyToolDefaults(savedData.options || {});
  const defaultInputs = data.default_inputs || data.runtime_inputs || {};
  for (const [name, value] of Object.entries(defaultInputs)) {
    const field = $('tool-option-' + name);
    if (field && !field.value.trim()) field.value = value;
  }
  if (DIRECTORY_BRUTEFORCE_TOOLS.has(tool) && wordlistField()) setWordlistPrompt(tool);
  else setText('schema-note', 'Structured controls for ' + tool + '. Blank uses daemon defaults. Prefix flags are editable before running.');
}
function readTypedOptions() {
  const values = {};
  for (const [name, meta] of Object.entries(toolMetadata)) {
    const item = $('tool-option-' + name);
    if (!item) continue;
    if (meta.kind === 'bool') {
      if (item.value) values[name] = item.value === 'true';
    } else if (item.value.trim()) {
      values[name] = meta.kind === 'int' ? number(item.id) : item.value;
    }
  }
  return values;
}
function options() {
  const advanced = jsonObject($('a-options').value, 'Advanced options');
  for (const [key, value] of Object.entries(readTypedOptions())) {
    if (key in advanced && JSON.stringify(advanced[key]) !== JSON.stringify(value)) {
      throw new Error('Set ' + key + ' in its structured field or Advanced options, not conflicting values in both');
    }
    advanced[key] = value;
  }
  if ($('a-native').value.trim() && advanced.native_args) throw new Error('Use Prefix flags or Advanced native_args, not both');
  if (advanced.timeout !== undefined && advanced.timeout !== number('a-timeout')) throw new Error('Set timeout in the Job timeout field');
  return advanced;
}
function launchPayload() {
  const tool = $('a-tool').value.trim();
  if (tool !== selectedTool) throw new Error('Wait for the selected tool’s controls to load');
  if (DIRECTORY_BRUTEFORCE_TOOLS.has(tool)) {
    const field = wordlistField();
    if (!field || !field.value.trim()) throw new Error('Enter the wordlist file path for ' + tool + '. Warden saves it for later runs.');
  }
  const payload = { tool, target: $('a-target').value.trim(), native: $('a-native').value, options: options(), timeout: number('a-timeout') };
  if ($('a-rotate')?.checked) payload.options.rotate_ip = true;
  return payload;
}
function openToolDialog(name) {
  if (name) $('a-tool').value = name;
  openDialog('tool-launch-dialog');
  if (name) {
    loadSchema().then(() => {
      const field = wordlistField();
      if (DIRECTORY_BRUTEFORCE_TOOLS.has(name) && field && !field.value.trim()) field.focus();
      else $('a-target').focus();
    }).catch(error => message(error.message, false));
  }
}
async function loadToolDefault() {
  const tool = $('a-tool').value.trim();
  if (!tool) throw new Error('Choose a tool first');
  await loadSchema();
  const data = await get('/api/tool-defaults?tool=' + encodeURIComponent(tool));
  if (data.default_prefix_flags !== undefined) toolDefaultPrefix = String(data.default_prefix_flags);
  if (data.pinned_prefix_flags !== undefined) toolPinnedPrefix = String(data.pinned_prefix_flags);
  setPinnedPrefixNote();
  if (!Object.keys(data.options || {}).length) throw new Error('No saved defaults for ' + tool);
  applyToolDefaults(data.options);
  setWordlistPrompt(tool);
  message('Loaded saved defaults for ' + tool + '.', true);
}
function updateGuidedNoteFromTargets() {
  const tools = [...document.querySelectorAll('#guided-groups input[type=checkbox]:checked')].map(input => input.value);
  if (!tools.length) throw new Error('Select at least one discovery, crawl, parameter or validation tool');
  if (!tools.some(name => GUIDED_STAGE_TOOLS.has(name))) {
    throw new Error('Select a crawler, technology or parameter tool for url-params (for example katana, whatweb, arjun or x8); httpx alone only probes');
  }
  const target = $('guided-target').value.trim() || $('wf-target').value.trim() || $('w-target').value.trim();
  if (!target) throw new Error('Enter a target seed for the selected tools');
  return { tools, target };
}
function guidedOptions() {
  const options = {};
  for (const card of document.querySelectorAll('#guided-options .guided-option')) {
    const tool = card.dataset.tool;
    const chosen = {};
    for (const input of card.querySelectorAll('input[data-option]')) {
      if (input.dataset.dirty !== '1') continue;
      const value = input.value.trim();
      if (input.dataset.option === 'prefix') {
        if (value) chosen.prefix_flags = value;
      } else if (value) {
        chosen[input.dataset.option] = value;
      }
    }
    if (Object.keys(chosen).length) options[tool] = chosen;
  }
  return options;
}
async function runGuidedTools() {
  const { tools, target } = updateGuidedNoteFromTargets();
  await perform(null, 'run-recipe', {
    name: 'url-params', target, tools,
    max_hosts: number('guided-max'), timeout: number('guided-timeout'), options: guidedOptions()
  });
  go('runs');
}
function addWorkflowStage() {
  const id = $('wf-node-id').value.trim(), tool = $('wf-tool').value.trim();
  if (!id || !tool) throw new Error('Stage ID and tool are required');
  if (!/^[A-Za-z0-9_-]{1,40}$/.test(id)) throw new Error('Stage ID must be 1..40 letters, digits, underscores or hyphens');
  if (workflowNodes.some(item => item.id === id)) throw new Error('Stage ID ' + id + ' already exists');
  const from = $('wf-from').value.split(',').map(value => value.trim()).filter(Boolean);
  for (const reference of from) {
    if (reference === id) throw new Error('A stage cannot read its own output');
    if (!workflowNodes.some(item => item.id === reference)) throw new Error('From stage ' + reference + ' must be added first');
  }
  const maximum = $('wf-node-max').value.trim() ? number('wf-node-max') : null;
  const stageOptions = jsonObject($('wf-options').value, 'Stage options');
  const paramsOnly = $('wf-params').checked;
  if (tool === 'url-triage' && paramsOnly && stageOptions.params_only === undefined) stageOptions.params_only = true;
  workflowNodes.push(workflowStage(id, tool, from, $('wf-output').value || '', {
    kind: $('wf-kind').value, transform: $('wf-transform').value, max_targets: maximum,
    params_only: paramsOnly, options: stageOptions
  }));
  for (const control of ['wf-node-id', 'wf-tool', 'wf-from', 'wf-kind', 'wf-transform', 'wf-output', 'wf-node-max']) {
    if ($(control)) $(control).value = '';
  }
  $('wf-options').value = '{}';
  $('wf-params').checked = false;
  $('wf-node-id').focus();
  renderWorkflow();
  message('Added stage ' + id + '. Nothing has been launched.', true);
}
function workflowTarget() {
  const raw = $('wf-target').value.trim();
  if (!raw) return '';
  if (raw.includes('://')) {
    let parsed;
    try { parsed = new URL(raw); } catch (error) { throw new Error('Target seed is not a valid URL'); }
    if (!parsed.hostname) throw new Error('Target seed has no hostname');
    return parsed.hostname;
  }
  return raw.split('/')[0];
}
function workflowSpec() {
  const name = $('wf-name').value.trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(name)) throw new Error('Workflow name must be 1..64 letters, digits, underscores or hyphens');
  if (!workflowNodes.length) throw new Error('Add at least one stage');
  const nodeIds = new Set(workflowNodes.map(stage => stage.id));
  for (const stage of workflowNodes) {
    for (const reference of stage.from || []) {
      if (reference === stage.id) throw new Error('A stage cannot read its own output');
      if (!nodeIds.has(reference)) throw new Error('Stage ' + stage.id + ' references an unknown node: ' + reference);
    }
  }
  const spec = {
    version: 1, name, nodes: workflowNodes.map(stage => {
      const item = { id: stage.id, tool: stage.tool };
      if (stage.from.length) {
        const source = { from: [...stage.from] };
        if (stage.kind) source.kind = stage.kind;
        if (stage.transform) source.transform = stage.transform;
        if (stage.params_only) source.params_only = true;
        item.input = source;
      } else item.input = 'target';
      if (stage.output) item.output = stage.output;
      if (stage.max_targets) item.max_targets = stage.max_targets;
      if (stage.on_upstream_failure === 'skip') item.on_upstream_failure = 'skip';
      const stageOptions = { ...stage.options };
      if (stage.tool === 'url-triage' && stage.params_only && stageOptions.params_only === undefined) stageOptions.params_only = true;
      if (Object.keys(stageOptions).length) item.options = stageOptions;
      return item;
    })
  };
  spec.max_targets = number('wf-max-targets');
  spec.timeout = number('wf-timeout');
  const target = workflowTarget();
  if (target) spec.target = target;
  return spec;
}
async function saveWorkflow() {
  const spec = workflowSpec();
  const save = overwrite => perform(loadPresets, 'preset-save', { name: spec.name, spec, overwrite });
  try {
    await save($('wf-overwrite').checked);
  } catch (error) {
    // Preview, run, bind and schedule all persist the builder graph first. When
    // that name already exists those buttons stopped on a bare error that
    // pointed at a checkbox elsewhere in the page, so offer the replace here.
    if (!/already exists/.test(error.message || '')
        || !confirm('A workflow named ' + spec.name + ' already exists. Replace it with this builder graph?')) throw error;
    await save(true);
  }
  return spec;
}
async function confirmAttackRepairs(preview) {
  const rows = (preview?.repairs || []).filter(row => row.requires_confirmation);
  if (!rows.length) return false;
  const lines = rows.map(row => {
    const before = row.before === undefined ? 'original' : row.before;
    const after = row.max_targets !== undefined ? 'max_targets ' + row.max_targets : 'repaired';
    return (row.node || row.tool || 'stage') + ' (' + (row.tool || '') + '): ' + before + ' -> ' + after;
  });
  if (!confirm('Warden will lower attack-tool limits for this run:\n' + lines.join('\n') + '\n\nConfirm these limits?')) {
    throw new Error('Run cancelled: attack-tool repairs not confirmed');
  }
  return true;
}
function workflowPreviewErrors(errors) {
  return (errors || []).map(item => {
    if (typeof item === 'string') return item;
    if (item && typeof item === 'object') {
      const detail = Array.isArray(item.errors) ? item.errors.join('; ')
        : (item.message || JSON.stringify(item));
      return (item.node ? item.node + ': ' : '') + detail;
    }
    return String(item);
  }).join('; ');
}
async function runWorkflow(kind) {
  const target = workflowTarget();
  const spec = await saveWorkflow();
  const payload = { name: spec.name, target: target || spec.target || undefined };
  if (kind === 'preview') {
    await perform(null, 'preset-preview', payload);
    return;
  }
  const preview = await act('preset-preview', payload);
  if (preview && preview.valid === false) throw new Error('Not launched: ' + workflowPreviewErrors(preview.errors));
  const confirmed = await confirmAttackRepairs(preview);
  await perform(null, 'preset-run', confirmed ? { ...payload, confirm_attack_repairs: true } : payload);
  go('runs');
}
async function runSavedPreset() {
  const payload = { name: $('preset-select').value, target: $('preset-target').value.trim() || undefined };
  if (!payload.name) throw new Error('Select a saved preset first');
  const preview = await act('preset-preview', payload);
  if (preview && preview.valid === false) throw new Error('Not launched: ' + workflowPreviewErrors(preview.errors));
  const confirmed = await confirmAttackRepairs(preview);
  await perform(null, 'preset-run', confirmed ? { ...payload, confirm_attack_repairs: true } : payload);
}
async function runPipelineFromPath() {
  const path = pipelinePath('running');
  if (!path) return;
  const preview = await act('pipeline-preview', { path });
  if (preview && preview.valid === false) throw new Error('Not launched: ' + workflowPreviewErrors(preview.errors));
  const confirmed = await confirmAttackRepairs(preview);
  await perform(null, 'run-pipeline', confirmed ? { path, confirm_attack_repairs: true } : { path });
}
async function loadWorkflowPreset() {
  const name = $('preset-select').value;
  if (!name) throw new Error('Select a saved preset first');
  const spec = await get('/api/preset?name=' + encodeURIComponent(name));
  applyWorkflowSpec(spec, name);
  message('Loaded workflow ' + name + ' into the builder.', true);
}
async function bindWorkflow() {
  const profile = state.selectedWorkspace || $('ws-select').value;
  if (!profile) throw new Error('Select a profile first');
  const spec = await saveWorkflow();
  await perform(loadWorkflowBinding, 'workflow-bind', {
    profile, preset: spec.name, mode: $('wf-mode').value, interval: number('wf-interval')
  });
}
async function loadBoundWorkflow() {
  if (!boundWorkflow) throw new Error('No workflow is bound to this profile');
  const name = boundWorkflow.preset;
  const spec = await get('/api/preset?name=' + encodeURIComponent(name));
  applyWorkflowSpec(spec, name);
  $('wf-mode').value = boundWorkflow.mode || 'oneshot';
  $('wf-interval').value = boundWorkflow.interval ?? 86400;
  message('Loaded bound workflow ' + name + ' from the profile binding.', true);
}
async function unbindWorkflow() {
  const profile = state.selectedWorkspace || $('ws-select').value;
  if (!profile) throw new Error('Select a profile first');
  if (confirm('Remove the workflow binding for ' + profile + '? The saved preset and scan results remain.')) {
    return perform(loadWorkflowBinding, 'workflow-unbind', { profile });
  }
}
async function scheduleWorkflow() {
  const spec = await saveWorkflow();
  const preview = await act('pipeline-preview', { spec });
  if (preview && preview.valid === false) throw new Error('Not scheduled: ' + workflowPreviewErrors(preview.errors));
  if (await confirmAttackRepairs(preview)) spec.confirm_attack_repairs = true;
  await perform(loadSchedules, 'pipeline-schedule', {
    spec, interval: number('wf-interval'), name: spec.name
  });
  go('schedules');
}
async function scheduleSavedPreset() {
  const name = $('schedule-preset').value;
  if (!name) throw new Error('Select a saved preset first');
  const spec = await get('/api/preset?name=' + encodeURIComponent(name));
  if (!spec.target) {
    const target = prompt('Target seed for schedule ' + name);
    if (!target || !target.trim()) throw new Error('A schedule needs a target');
    spec.target = target.trim();
  }
  const preview = await act('pipeline-preview', { spec });
  if (preview && preview.valid === false) throw new Error('Not scheduled: ' + workflowPreviewErrors(preview.errors));
  if (await confirmAttackRepairs(preview)) spec.confirm_attack_repairs = true;
  await perform(loadSchedules, 'pipeline-schedule', { spec, interval: number('schedule-interval'), name });
}
function workflowTemplate(kind) {
  const target = $('wf-target').value.trim() || $('w-target').value.trim();
  if (target) $('wf-target').value = target;
  if (!$('wf-name').value.trim()) $('wf-name').value = kind === 'recon' ? 'lab-recon' : 'lab-web-validation';
  if (kind === 'recon') {
    workflowNodes = [
      workflowStage('subdomains', 'subfinder', [], 'asset'),
      workflowStage('probe', 'httpx', ['subdomains'], 'endpoint', { kind: 'asset' }),
      workflowStage('crawl', 'katana', ['probe'], 'endpoint', { kind: 'endpoint', transform: 'url' }),
      workflowStage('deepjs', 'deep-crawler', [], 'endpoint', { options: { max_urls: 0, max_runtime: 0, no_params: true } }),
      workflowStage('tech', 'whatweb', ['crawl', 'deepjs'], 'endpoint', { kind: 'endpoint', transform: 'url' }),
      workflowStage('triage', 'url-triage', ['crawl', 'deepjs', 'tech'], 'endpoint', { params_only: false, options: { unique: 'url' } })
    ];
  } else {
    workflowNodes = [
      workflowStage('subdomains', 'subfinder', [], 'asset'),
      workflowStage('passive-urls', 'gau', ['subdomains'], 'endpoint', { kind: 'asset', transform: 'host' }),
      workflowStage('crawl', 'katana', ['subdomains'], 'endpoint', { kind: 'asset', transform: 'url' }),
      workflowStage('deepjs', 'deep-crawler', [], 'endpoint', { options: { max_urls: 0, max_runtime: 0, no_params: true } }),
      workflowStage('tech', 'whatweb', ['passive-urls', 'crawl', 'deepjs'], 'endpoint', { kind: 'endpoint', transform: 'url' }),
      workflowStage('triage-endpoints', 'url-triage', ['passive-urls', 'crawl', 'deepjs', 'tech'], 'endpoint', { options: { unique: 'endpoint' } }),
      workflowStage('params', 'arjun', ['triage-endpoints'], 'endpoint', { kind: 'endpoint' }),
      workflowStage('triage', 'url-triage', ['passive-urls', 'crawl', 'deepjs', 'tech', 'params'], 'endpoint', { params_only: true, options: { unique: 'param', params_only: true } }),
      workflowStage('xss', 'dalfox', ['triage'], 'finding_candidate', { kind: 'endpoint' }),
      workflowStage('sqli', 'sqlmap', ['triage'], 'finding_candidate', { kind: 'endpoint' }),
      workflowStage('ssti', 'sstimap', ['triage'], 'finding_candidate', { kind: 'endpoint' }),
      workflowStage('cmdi', 'commix', ['triage'], 'finding_candidate', { kind: 'endpoint' })
    ];
  }
  renderWorkflow();
  message('Loaded the ' + kind + ' template. Review readiness and caps, then save.', true);
}
function resumePlanUrl(id) {
  return '/api/resume-plan?run=' + encodeURIComponent(id) + '&fresh_budget=1&retry_failed=1';
}
async function refreshResumePlan(run) {
  if (!run || !state.resumePlan || state.resumePlan.run_id !== run.id) return;
  if (state.resumePlan.state === run.state) return;
  try {
    const plan = await get(resumePlanUrl(run.id));
    if (run.id !== state.selectedRunId) return;
    state.resumePlan = plan;
  } catch (error) {
    if (error instanceof StaleResponse) throw error;
  }
}
async function loadRunDetail() {
  const id = state.selectedRunId;
  if (!id) return;
  const liveRun = state.runs.some(run => run.id === id);
  const [progressResult, planResult] = await Promise.all([
    liveRun
      ? get('/api/run-progress?run=' + encodeURIComponent(id)).then(value => ({ value })).catch(error => ({ error }))
      : Promise.resolve({ value: null }),
    // A durable checkpoint can outlive the live run list. Its resume plan is
    // still addressable by run id, so always ask for it before deciding the
    // run is missing.
    get(resumePlanUrl(id)).then(value => ({ value })).catch(error => ({ error }))
  ]);
  if (id !== state.selectedRunId) return;
  state.runProgress = progressResult.value || null;
  state.resumePlan = planResult.value || null;
  state.resumePlanError = planResult.error && !(planResult.error instanceof StaleResponse)
    ? (planResult.error.message || text(planResult.error)) : '';
  if (progressResult.error && !(progressResult.error instanceof StaleResponse)) {
    setText('run-detail-board-note', progressResult.error.message || text(progressResult.error));
  }
  renderRunDetail();
}
function runJob(run) {
  if (!run) return null;
  const ids = [];
  if (Array.isArray(run.job_ids)) ids.push(...run.job_ids);
  for (const stage of state.runProgress?.stages || []) ids.push(...(stage.jobs || []));
  return ids.map(id => state.jobs.find(job => job.id === id)).find(Boolean) || null;
}
function targetWorkflowChoices() {
  return (state.archetypes || []).filter(item => item.id && item.id !== 'exploitation-only');
}
function refreshTargetWorkflowNote() {
  const select = $('target-workflow');
  const note = $('target-workflow-note');
  if (!select || !note) return;
  const item = targetWorkflowChoices().find(entry => entry.id === select.value);
  note.textContent = item ? (item.description || '') + ' (' + (item.pipeline?.nodes || []).length + ' stages)' : 'Choose a workflow.';
}
async function openTargetDialog() {
  if (!state.archetypes.length) await loadArchetypes();
  const select = $('target-workflow');
  if (select) {
    select.replaceChildren();
    for (const item of targetWorkflowChoices()) {
      const option = document.createElement('option');
      option.value = item.id;
      option.textContent = item.name || item.id;
      select.appendChild(option);
    }
    const preferred = targetWorkflowChoices().find(item => item.id === 'deep-recon-2026');
    select.value = preferred ? preferred.id : (targetWorkflowChoices()[0]?.id || '');
    refreshTargetWorkflowNote();
  }
  if ($('target-rotate')) $('target-rotate').checked = true;
  if ($('target-setup')) $('target-setup').checked = true;
  if ($('target-switch')) $('target-switch').checked = true;
  if ($('target-rescan')) $('target-rescan').checked = false;
  openDialog('target-new-dialog');
  $('target-name')?.focus();
}
async function createTarget() {
  const payload = {
    target: $('target-name').value.trim(),
    workflow: $('target-workflow').value,
    auto_setup: $('target-setup').checked,
    rotate_ip: $('target-rotate').checked,
    switch: $('target-switch').checked,
    rescan: $('target-rescan').checked,
    limits: {
      parallel: number('target-parallel'),
      host_parallel: number('target-host-parallel'),
      rate_cap: number('target-rate-cap'),
      host_rate_cap: number('target-host-rate-cap'),
      max_candidates: number('target-max-candidates'),
      max_output_lines: number('target-max-output-lines')
    }
  };
  if (!payload.target) throw new Error('Enter a target host or domain');
  await perform(reloadWorkspaceClients, 'target-new', payload);
  closeDialog('target-new-dialog');
}
function openWorkspaceDialog() {
  if ($('new-enforce')) $('new-enforce').checked = true;
  openDialog('workspace-new-dialog');
  $('new-name')?.focus();
}
async function createWorkspace() {
  const payload = {
    name: $('new-name').value.trim(),
    scope_lines: $('new-scope').value.split(/\r?\n/).map(value => value.trim()).filter(Boolean),
    auto_setup: $('new-setup').checked,
    enforce_scope: $('new-enforce').checked,
    switch: $('new-switch').checked,
    limits: {
      parallel: number('new-parallel'),
      host_parallel: number('new-host-parallel'),
      rate_cap: number('new-rate-cap'),
      host_rate_cap: number('new-host-rate-cap'),
      max_candidates: number('new-max-candidates'),
      max_output_lines: number('new-max-output-lines')
    }
  };
  await perform(reloadWorkspaceClients, 'workspace-new', payload);
  closeDialog('workspace-new-dialog');
}
async function inspectDelete() {
  const name = state.selectedWorkspace || $('ws-select').value;
  if (!name) return;
  const details = await act('workspace-inspect-delete', { name });
  pendingDelete = { name, ...details };
  const effect = details.effect || (details.managed
    ? 'Stop the owned daemon, remove registration and archive its files.'
    : 'Remove this connection shortcut only; its daemon and results remain.');
  setText('delete-description', typeof effect === 'string' ? effect : JSON.stringify(effect));
  setText('delete-counts', (details.jobs ?? 0) + ' jobs · ' + (details.candidates ?? 0) + ' candidates');
  if ($('delete-save-fields')) $('delete-save-fields').hidden = !(details.managed && details.unsaved);
  setText('delete-save-path', '');
  if ($('delete-discard')) $('delete-discard').checked = false;
  openDialog('workspace-delete-dialog');
  $('delete-cancel')?.focus();
}
async function confirmDelete() {
  if (!pendingDelete) return;
  const payload = { name: pendingDelete.name, revision: pendingDelete.revision, discard: false };
  if (pendingDelete.managed && pendingDelete.unsaved) {
    const save = $('delete-save-path').value.trim(), discard = $('delete-discard').checked;
    if (Boolean(save) === discard) throw new Error('Choose a save path OR discard; Cancel keeps the profile.');
    payload.discard = discard;
    if (save) payload.save_path = save;
  }
  await perform(reloadWorkspaceClients, 'workspace-delete', payload);
  closeDialog('workspace-delete-dialog');
  pendingDelete = null;
}
function parseRoute() {
  const raw = location.hash.replace(/^#\/?/, '') || 'mission';
  const [path, search] = raw.split('?');
  const parts = path.split('/').filter(Boolean);
  let page = parts[0] || 'mission';
  let runId = null;
  if (page === 'workflows' && parts[1] === 'builder') page = 'builder';
  if (page === 'runs' && parts[1]) {
    runId = decodeURIComponent(parts[1]);
    page = 'run-detail';
  }
  if (page === 'run-detail' && parts[1]) runId = decodeURIComponent(parts[1]);
  if (page === 'run-detail' && !runId) page = 'runs';
  if (!PAGE_TITLES[page]) page = 'mission';
  return { page, runId, query: new URLSearchParams(search || '') };
}
function updateNav(page) {
  const target = page === 'builder' ? 'workflows' : page === 'run-detail' ? 'runs' : page;
  for (const item of document.querySelectorAll('.nav-item[data-nav]')) {
    const active = item.dataset.nav === target;
    item.classList.toggle('active', active);
    item.setAttribute('aria-current', active ? 'page' : 'false');
  }
}
async function applyRoute() {
  const previous = state.page;
  const route = parseRoute();
  if (previous !== route.page) viewEpoch += 1;
  state.page = route.page;
  state.query = route.query;
  state.selectedRunId = route.runId;
  if (route.page === 'endpoints' && route.query.get('url')) {
    state.selectedEndpoint = route.query.get('url');
    state.requestedEndpoint = route.query.get('url');
    state.endpointLookup = route.query.get('url');
    state.endpointLookupBusy = true;
  } else if (route.page === 'endpoints') {
    state.endpointLookup = null;
    state.endpointLookupBusy = false;
  }
  if (route.page === 'domains') {
    if ($('domain-search')) $('domain-search').value = route.query.get('domain') || '';
    if ($('domain-tech')) $('domain-tech').value = route.query.get('tech') || '';
  }
  if (route.page === 'subdomains') {
    if ($('subdomain-search')) $('subdomain-search').value = route.query.get('domain') || '';
    if ($('subdomain-tech')) $('subdomain-tech').value = route.query.get('tech') || '';
  }
  if (route.page === 'endpoints' && previous !== 'endpoints') state.endpointTab = 'overview';
  if (route.page === 'review') {
    const bucket = route.query.get('bucket');
    state.reviewBucket = MANUAL_BUCKETS.includes(bucket) ? bucket : 'all';
  }
  for (const panel of document.querySelectorAll('[data-page-panel]')) panel.classList.toggle('active', panel.dataset.pagePanel === state.page);
  updateNav(state.page);
  if (previous !== state.page && $('main')) $('main').scrollTop = 0;
  setSidebar(false);
  document.title = 'Warden · ' + (PAGE_TITLES[state.page] || 'Console');
  renderPage();
  await onPageEnter(state.page);
  if (previous !== state.page) refresh();
}
async function onPageEnter(page) {
  if (page === 'database') await loadDatabase().catch(() => {});
  if (page === 'runs') { await loadCheckpointRuns(); renderRuns(); }
  if (page === 'coverage') await ensureCoverage();
  if (page === 'findings') await ensureEvidence();
  if (page === 'tools' || page === 'validators') await loadTools().catch(() => {});
  if (page === 'builder') await loadWorkflowBinding().catch(() => {});
  if (page === 'run-detail') await loadRunDetail();
}
function go(target) {
  const raw = text(target).replace(/^#?\/?/, '');
  if (!raw) return;
  const next = '#/' + raw;
  if (location.hash === next) applyRoute();
  else location.hash = next;
}
function hideSearch() {
  const results = $('search-results');
  if (results) results.hidden = true;
}
function renderSearch() {
  const input = $('global-search');
  const root = $('search-results');
  if (!input || !root) return;
  const query = input.value.trim().toLowerCase();
  root.replaceChildren();
  if (!query) {
    root.hidden = true;
    return;
  }
  const results = [];
  for (const [page, label, detail] of PAGE_INDEX) {
    if ((label + ' ' + detail).toLowerCase().includes(query)) results.push({ label, detail, action: () => go(page), icon: 'grid' });
  }
  for (const endpoint of endpointList().filter(item => item.url.toLowerCase().includes(query)).slice(0, 6)) {
    results.push({ label: pathOf(endpoint.url), detail: endpoint.host + ' · endpoint', action: () => openEndpoint(endpoint.url), icon: 'crosshair' });
  }
  const searchable = new Map();
  for (const candidate of [...(state.candidates || []), ...(state.findings || []), ...(state.scripts || [])]) {
    if (candidate && !searchable.has(candidate.index)) searchable.set(candidate.index, candidate);
  }
  for (const candidate of [...searchable.values()].filter(item => candidateDisplay(item).toLowerCase().includes(query)).slice(0, 5)) {
    results.push({ label: candidateDisplay(candidate), detail: (candidate.tool || 'tool') + ' · candidate', action: () => openCandidate(candidate), icon: 'file' });
  }
  if (!results.length) {
    const none = node('div', 'search-result');
    add(none, icon('search'), node('div', 'copy', 'No matches in this view.'));
    root.appendChild(none);
  } else {
    for (const result of results.slice(0, 12)) {
      const item = document.createElement('button');
      item.type = 'button';
      item.className = 'search-result';
      const copy = node('div', 'copy');
      add(copy, node('b', '', result.label), node('span', '', result.detail));
      add(item, icon(result.icon), copy, node('kbd', '', '↵'));
      item.addEventListener('click', safely(() => {
        hideSearch();
        input.value = '';
        result.action();
      }));
      root.appendChild(item);
    }
  }
  root.hidden = false;
}
function hideSidebar() {
  setSidebar(false);
}
async function reloadSurface() {
  const query = state.page === 'subdomains' ? text($('subdomain-search')?.value).trim() : '';
  // Ask the daemon for a rebuild instead of only re-reading a cached page; the
  // previous rows stay visible and are labelled until the walk publishes.
  state.surface = await get('/api/surface?limit=1000&refresh=1'
    + (query ? '&search=' + encodeURIComponent(query) : ''));
  renderShell();
  renderPage();
  message(state.surface?.building
    ? 'Surface rebuild started; the previous snapshot stays visible until it finishes.'
    : 'Surface refreshed.', true);
}
function bindStaticEvents() {
  document.addEventListener('click', event => {
    const target = event.target instanceof Element ? event.target : null;
    const nav = target?.closest('[data-nav]');
    if (nav) {
      event.preventDefault();
      go(nav.dataset.nav);
      return;
    }
    if (!target?.closest('.global-search')) hideSearch();
  });
  window.addEventListener('hashchange', safely(applyRoute));
  window.addEventListener('keydown', event => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      $('global-search')?.focus();
    }
    if (event.key === 'Escape') {
      hideSearch();
      hideSidebar();
      setDrawer(false);
    }
  });
  bind('nav-toggle', () => setSidebar(!$('app').classList.contains('nav-open')));
  bind('sidebar-backdrop', hideSidebar);
  bind('global-search', renderSearch, 'input');
  bind('global-search', () => { if (!$('global-search').value.trim()) hideSearch(); }, 'focus');
  $('global-search')?.addEventListener('keydown', event => {
    if (event.key === 'Enter') {
      const first = $('search-results')?.querySelector('.search-result');
      if (first) first.click();
    }
  });
  bind('ws-select', async () => {
    const name = $('ws-select').value;
    if (!name) return;
    try { await switchWorkspace(name); } catch (error) { await loadWorkspaces(); throw error; }
  }, 'change');
  bind('ws-new', openWorkspaceDialog);
  bind('ws-new-inline', openWorkspaceDialog);
  bind('target-new', openTargetDialog);
  bind('target-new-inline', openTargetDialog);
  bind('target-close', () => closeDialog('target-new-dialog'));
  bind('target-cancel', () => closeDialog('target-new-dialog'));
  bind('target-create', createTarget);
  bind('target-workflow', refreshTargetWorkflowNote, 'change');
  bind('new-close', () => closeDialog('workspace-new-dialog'));
  bind('new-cancel', () => closeDialog('workspace-new-dialog'));
  bind('new-create', createWorkspace);
  bind('ws-start', () => perform(reloadWorkspaceClients, 'workspace-start', { name: state.selectedWorkspace || $('ws-select').value }));
  bind('sessions-select', () => loadSessionDetail().catch(() => {}), 'change');
  bind('ws-delete', inspectDelete);
  bind('delete-close', () => { closeDialog('workspace-delete-dialog'); pendingDelete = null; });
  bind('delete-cancel', () => { closeDialog('workspace-delete-dialog'); pendingDelete = null; });
  bind('delete-confirm', confirmDelete);
  bind('scope-apply', () => perform(null, 'set-parallel', { value: number('scope-parallel'), host_parallel: number('scope-host-parallel') }));
  bind('btn-pause', () => perform(null, 'pause'));
  bind('btn-resume', () => perform(null, 'resume'));
  bind('rotator-toggle', toggleRotator);
  bind('rotator-start', startRotator);
  bind('rotator-stop', stopRotator);
  bind('rotator-refresh', () => perform(null, 'iprotator-refresh'));
  bind('db-refresh', async () => { await refresh(); message('Database refreshed.', true); });
  bind('db-stop-jobs', () => {
    if (!window.confirm('Cancel every queued or running job in this workspace? Delete all data stays blocked until they stop.')) return;
    return perform(null, 'stop-jobs', {});
  });
  bind('db-prune', () => {
    if (!window.confirm('Purge stored subdomains whose host never returned an HTTP status? Verified findings are kept.')) return;
    return perform(null, 'db-prune', {});
  });
  bind('db-clear', () => {
    if (!window.confirm('Delete every candidate and OSINT record in this workspace database, including the last automatic prune record? This cannot be undone. It is refused while jobs are queued or running: stop them first.')) return;
    return perform(null, 'db-clear', {});
  });
  bind('jobs-drop-filter', renderJobs, 'change');
  bind('jobs-state-filter', () => refresh(), 'change');
  bind('osint-start', () => perform(null, 'osint-start'));
  bind('osint-stop', () => perform(null, 'osint-stop'));
  bind('osint-refresh', async () => { await refresh(); message('OSINT details refreshed.', true); });
  bind('osint-scan', () => perform(null, 'osint-scan'));
  bind('osint-target-scan', () => {
    const target = $('osint-target').value.trim();
    if (!target) throw new Error('Enter one in-scope target to scan');
    return perform(null, 'osint-scan', { target });
  });
  bind('osint-reset', () => {
    if (confirm('Clear extracted OSINT records and crawl history? Jobs and candidates are untouched.')) {
      return perform(null, 'osint-clear');
    }
  });
  bind('osint-search', renderOsint, 'input');
  bind('tracking-search', renderTracking, 'input');
  // The table is rebuilt on every refresh, so listen on the body: a click on a
  // replaced row still reaches the handler with the row that is on screen.
  bind('tracking-rows', event => {
    const row = event.target.closest('tr[data-id]');
    if (!row || event.target.closest('button')) return;
    state.trackingSelected = state.trackingSelected === row.dataset.id ? '' : row.dataset.id;
    renderTracking();
  }, 'click');
  bind('tracking-shared', () => { renderTracking(); return refresh(); }, 'change');
  bind('tracking-refresh', refresh);
  // The daemon returns a bounded page, so filters must reach it to see rows
  // beyond the first page (for example the email samples).
  bind('osint-search', () => refresh(), 'change');
  bind('osint-kind', () => { renderOsint(); return refresh(); }, 'change');
  bind('osint-filter-clear', () => {
    if ($('osint-search')) $('osint-search').value = '';
    if ($('osint-kind')) $('osint-kind').value = '';
    renderOsint();
  });
  bind('activity-toggle', () => setDrawer(!$('activity-drawer').classList.contains('open')));
  bind('activity-close', () => setDrawer(false));
  bind('drawer-backdrop', () => setDrawer(false));
  bind('activity-page-link', () => { setDrawer(false); go('activity'); });
  bind('activity-refresh', async () => { await refresh(); message('Activity refreshed.', true); });
  bind('activity-open-drawer', () => setDrawer(true));
  bind('surface-refresh', reloadSurface);
  bind('open-ports-refresh', reloadSurface);
  bind('open-ports-search', renderOpenPorts, 'input');
  bind('open-ports-clear', () => {
    if ($('open-ports-search')) $('open-ports-search').value = '';
    renderOpenPorts();
  });
  bind('domain-refresh', reloadSurface);
  bind('subdomain-refresh', reloadSurface);
  bind('domain-search', renderDomains, 'input');
  bind('domain-tech', renderDomains, 'input');
  bind('subdomain-search', renderSubdomains, 'input');
  bind('subdomain-search', () => refresh(), 'change');
  bind('subdomain-tech', renderSubdomains, 'input');
  bind('subdomain-status', renderSubdomains, 'change');
  bind('domain-clear', () => {
    if ($('domain-search')) $('domain-search').value = '';
    if ($('domain-tech')) $('domain-tech').value = '';
    renderDomains();
  });
  bind('subdomain-clear', () => {
    if ($('subdomain-search')) $('subdomain-search').value = '';
    if ($('subdomain-tech')) $('subdomain-tech').value = '';
    if ($('subdomain-status')) $('subdomain-status').value = '';
    renderSubdomains();
  });
  bind('domain-open-subdomains', () => openSubdomains('', $('domain-tech')?.value.trim() || ''));
  bind('subdomain-open-domains', () => openDomains('', $('subdomain-tech')?.value.trim() || ''));
  bind('coverage-refresh', async () => {
    await loadCoverage(true);
    message('Coverage loaded.', true);
  });
  bind('coverage-mark', async () => {
    const target = $('coverage-mark-target').value.trim();
    if (!target) throw new Error('Coverage target is required');
    await perform(null, 'coverage-mark', {
      target, number: number('coverage-mark-number'),
      status: $('coverage-mark-status').value, note: $('coverage-mark-note').value.trim()
    });
    await loadCoverage(true);
  });
  bind('settings-profile-add', async () => {
    const name = $('settings-profile-name').value.trim();
    const headers_file = $('settings-profile-file').value.trim();
    if (!name || !headers_file) throw new Error('Profile name and headers file are required');
    await perform(null, 'profile-add', { name, headers_file });
    $('settings-profile-file').value = '';
  });
  bind('settings-profile-remove', () => {
    const name = $('settings-profile-name').value.trim();
    if (!name) throw new Error('Profile name is required');
    if (!confirm('Remove auth profile ' + name + '?')) return;
    return perform(null, 'profile-remove', { name });
  });
  bind('settings-key-add', async () => {
    const name = $('settings-key-name').value.trim();
    const value = $('settings-key-value').value;
    if (!name || !value) throw new Error('Key name and value are required');
    await perform(null, 'key-set', { name, value });
    $('settings-key-value').value = '';
  });
  bind('settings-key-remove', () => {
    const name = $('settings-key-name').value.trim();
    if (!name) throw new Error('Key name is required');
    if (!confirm('Remove session key ' + name + '?')) return;
    return perform(null, 'key-remove', { name });
  });
  bind('settings-notify-enable', () => {
    const config = $('settings-notify-config').value.trim();
    if (!config) throw new Error('Notify config path is required');
    const provider = $('settings-notify-provider').value.trim();
    return perform(null, 'notify-enable', {
      config, provider: provider || undefined,
      external_approved: $('settings-notify-approved').checked
    });
  });
  bind('settings-notify-disable', () => {
    if (!confirm('Disable external notifications?')) return;
    return perform(null, 'notify-disable');
  });
  bind('evidence-refresh', async () => {
    await loadEvidence();
    message('Evidence loaded.', true);
  });
  let endpointSearchTimer = null;
  bind('endpoint-search', () => {
    state.endpointLookup = null;
    state.requestedEndpoint = null;
    renderEndpoints();
    clearTimeout(endpointSearchTimer);
    endpointSearchTimer = setTimeout(() => refresh(), 300);
  }, 'input');
  bind('parameter-search', renderParameters, 'input');
  bind('parameter-bucket', renderParameters, 'change');
  bind('js-search', renderJavaScript, 'input');
  bind('content-search', renderContent, 'input');
  bind('tool-launch-open', () => openToolDialog($('a-tool').value || ''));
  bind('tool-launch-close', () => closeDialog('tool-launch-dialog'));
  bind('exploit-close', () => closeDialog('exploit-dialog'));
  bind('exploit-cancel', () => closeDialog('exploit-dialog'));
  bind('exploit-run', runExploitDialog);
  bind('a-tool', loadSchema, 'change');
  let schemaTimer = null;
  bind('a-tool', () => { clearTimeout(schemaTimer); schemaTimer = setTimeout(() => loadSchema({ quiet: true }).catch(error => message(error.message, false)), 250); }, 'input');
  bind('tool-default-load', loadToolDefault);
  bind('tool-form', async event => {
    const target = event.target;
    if (!(target instanceof HTMLElement) || target.dataset.option !== 'wordlist') return;
    const tool = $('a-tool').value.trim();
    if (!DIRECTORY_BRUTEFORCE_TOOLS.has(tool)) return;
    const wordlist = target.value.trim();
    if (!wordlist) return;
    const result = await act('tool-wordlist-save', { tool, wordlist });
    if (result?.options?.wordlist) target.value = result.options.wordlist;
    rememberTool();
    setWordlistPrompt(tool);
    message('Wordlist saved for ' + tool + '. It stays saved until you change it.', true);
  }, 'change');
  bind('tool-default-save', async () => {
    const tool = $('a-tool').value.trim();
    if (!tool) throw new Error('Choose a tool first');
    const chosen = options();
    const prefix = $('a-native').value.trim();
    if (prefix !== toolDefaultPrefix.trim()) chosen.prefix_flags = prefix;
    if (!Object.keys(chosen).length && prefix === toolDefaultPrefix.trim()) {
      const data = await get('/api/tool-defaults?tool=' + encodeURIComponent(tool));
      const saved = { ...(data.options || {}) };
      if ('prefix_flags' in saved || 'native_args' in saved) {
        delete saved.prefix_flags;
        delete saved.native_args;
        toolDrafts.delete(tool);
        if (!Object.keys(saved).length) return perform(null, 'tool-default-remove', { tool });
        return perform(null, 'tool-default-save', { tool, options: saved });
      }
      if (prefix) return message('Prefix flags are already the built-in defaults; change them to save a custom value.', true);
      // Saving nothing used to succeed and immediately report "no saved
      // defaults" on load; say so before writing an empty file.
      return message('No options selected; nothing to save as default.', false);
    }
    if (!Object.keys(chosen).length) return message('No options selected; nothing to save as default.', false);
    toolDrafts.delete(tool);
    return perform(null, 'tool-default-save', { tool, options: chosen });
  });
  bind('tool-default-clear', () => {
    const tool = $('a-tool').value.trim();
    if (tool && confirm('Clear saved defaults for ' + tool + '? Existing jobs are unchanged.')) {
      toolDrafts.delete(tool);
      return perform(async () => {
        if ($('a-tool').value.trim() === tool) {
          selectedTool = '';
          toolMetadata = {};
          await loadSchema();
        }
      }, 'tool-default-remove', { tool });
    }
  });
  bind('btn-prepare', () => perform(null, 'prepare', launchPayload()));
  bind('btn-run', async () => {
    const payload = launchPayload();
    const planned = await act('prepare', payload);
    report(planned, 'prepare');
    if (!planned.valid) throw new Error('Not launched: ' + (planned.errors || []).join('; '));
    closeDialog('tool-launch-dialog');
    // A rotation proxy is chosen at launch, so the prepare receipt cannot bind
    // it. Validation still ran; run without the stale plan fingerprint.
    return perform(null, 'run', payload.options.rotate_ip ? { ...payload } : { ...payload, plan: planned.plan });
  });
  bind('btn-monitor', () => perform(null, 'monitor-start', { ...launchPayload(), interval: number('a-interval') }));
  bind('btn-smoke', () => perform(null, 'smoke', { ...launchPayload(), expected: $('a-expected').value }));
  bind('result-clear', () => {
    state.lastReceipt = null;
    setText('action-result', '');
    syncClearButtons();
  });
  bind('deck-search', renderDeck, 'input');
  bind('deck-clear', () => { $('deck-search').value = ''; renderDeck(); });
  bind('t-ready-filter', renderReadiness, 'change');
  bind('btn-tools', loadTools);
  bind('btn-reload', () => perform(loadTools, 'custom-tool-reload'));
  bind('btn-tool-save', () => perform(loadTools, 'custom-tool-save', { text: $('t-def').value, overwrite: $('t-overwrite').checked }));
  bind('btn-tool-load', async () => {
    const name = $('t-custom').value;
    if (!name) throw new Error('Select a custom tool first');
    const detail = await get('/api/custom-tool?name=' + encodeURIComponent(name));
    $('t-def').value = detail.text;
  });
  bind('btn-tool-install', () => perform(loadTools, 'custom-tool-install', { name: $('t-custom').value }));
  bind('btn-tool-remove', () => {
    const name = $('t-custom').value;
    if (name && confirm('Remove definition ' + name + '? Existing jobs retain their parser.')) return perform(loadTools, 'custom-tool-remove', { name });
  });
  bind('guided-run', runGuidedTools);
  bind('btn-recipe', () => perform(null, 'run-recipe', {
    name: $('w-recipe').value, target: $('w-target').value.trim(),
    tools: $('w-tools').value.split(',').map(value => value.trim()).filter(Boolean),
    max_hosts: number('w-max'), timeout: number('w-timeout')
  }));
  bind('btn-preview', () => {
    const path = pipelinePath('previewing');
    if (path) return perform(null, 'pipeline-preview', { path });
  });
  bind('btn-pipeline', runPipelineFromPath);
  bind('w-path', () => { if ($('w-path').value.trim()) setPipelineNotice(''); }, 'input');
  bind('preset-refresh', loadPresets);
  bind('preset-select', () => { $('preset-name').value = $('preset-select').value; }, 'change');
  bind('preset-load', loadWorkflowPreset);
  bind('preset-save', () => perform(loadPresets, 'preset-save', {
    name: $('preset-name').value.trim(), path: $('preset-path').value.trim(), overwrite: $('preset-replace').checked
  }));
  bind('preset-remove', () => {
    const name = $('preset-select').value;
    if (name && confirm('Remove preset ' + name + '? Existing scan results remain.')) return perform(loadPresets, 'preset-remove', { name });
  });
  bind('preset-preview', () => perform(null, 'preset-preview', { name: $('preset-select').value, target: $('preset-target').value.trim() || undefined }));
  bind('preset-run', runSavedPreset);
  bind('wf-add', addWorkflowStage);
  bind('stage-edit-save', saveStageEditor);
  bind('stage-edit-cancel', () => { editingStage = null; closeDialog('stage-edit-dialog'); });
  bind('stage-edit-close', () => { editingStage = null; closeDialog('stage-edit-dialog'); });
  bind('wf-edit-tool', () => {
    const next = defaultPrefixForTool($('wf-edit-tool').value.trim());
    const field = $('wf-edit-prefix');
    if (field && (!field.value.trim() || field.value.trim() === editingPrefixDefault.trim())) field.value = next;
    editingPrefixDefault = next;
  }, 'change');
  bind('wf-save', saveWorkflow);
  bind('wf-template-recon', () => workflowTemplate('recon'));
  bind('wf-template-validation', () => workflowTemplate('validation'));
  bind('wf-clear', () => { workflowNodes = []; renderWorkflow(); message('Builder cleared. Saved presets are untouched.', true); });
  bind('wf-preview', () => runWorkflow('preview'));
  bind('wf-run', () => runWorkflow('run'));
  bind('wf-bind', bindWorkflow);
  bind('wf-bound-load', loadBoundWorkflow);
  bind('wf-unbind', unbindWorkflow);
  bind('wf-schedule', scheduleWorkflow);
  bind('schedule-add', scheduleSavedPreset);
  bind('run-detail-back', () => go('runs'));
  bind('run-detail-stop', () => {
    if (state.selectedRunId && confirm('Stop run ' + state.selectedRunId + '?')) return perform(null, 'stop-run', { run: state.selectedRunId });
  });
  bind('run-detail-log', () => {
    const run = state.runs.find(item => item.id === state.selectedRunId);
    const job = runJob(run);
    if (!job) throw new Error('No individual job is attached to this run yet');
    if (!job.report) throw new Error('No captured report for this run; native output is retained in Activity only');
    return showOutput(job);
  });
  bind('run-detail-export', () => {
    if ($('d-run')) $('d-run').value = state.selectedRunId || '';
    go('reports');
  });
  bind('out-next', () => outputJob && showOutput(outputJob, outputNext));
  bind('out-reset', () => outputJob && showOutput(outputJob, 0));
  bind('output-close', () => closeDialog('output-dialog'));
  bind('btn-save', () => perform(null, 'save', { path: $('d-path').value.trim(), force: $('d-force').checked }));
  bind('btn-export', () => perform(null, 'export', { path: $('d-path').value.trim(), format: $('d-format').value, run: $('d-run').value.trim() || undefined }));
  bind('btn-diff', () => perform(null, 'diff', { path: $('d-path').value.trim(), against: $('d-against').value.trim() || undefined }));
  bind('btn-ingest', () => perform(null, 'ingest', { path: $('d-ingest').value.trim(), format: $('d-format-in').value.trim() }));
  bind('bbot-attach', () => perform(null, 'attach-bbot', { path: $('bbot-path').value.trim(), target: $('bbot-target').value.trim() }));
  bind('bbot-launch', () => {
    const payload = { target: $('bbot-target').value.trim(), profile: $('bbot-profile').value, timeout: number('w-timeout'),
      keep_raw: $('bbot-keep-raw').checked, skip_keyless: $('bbot-skip-keyless').checked };
    if (payload.profile === 'active-http') payload.rate = number('bbot-rate');
    return perform(null, 'launch-bbot', payload);
  });
  bind('bbot-prune-raw', () => {
    if (!confirm('Delete kept BBOT NDJSON runs beyond the retention limits? Runs still active are kept.')) return;
    return perform(null, 'bbot-raw-prune', {});
  });
  bind('trickest-inspect', () => perform(null, 'trickest-inspect', {
    workflow: $('trickest-workflow').value.trim() || undefined, space: $('trickest-space').value.trim() || undefined,
    project: $('trickest-project').value.trim() || undefined, url: $('trickest-url').value.trim() || undefined
  }));
  bind('trickest-run', () => {
    if (!$('trickest-approved').checked) throw new Error('Confirm the reviewed workflow and cloud processing before submitting seeds');
    return perform(null, 'run-trickest', {
      binding: $('trickest-binding').value.trim(),
      seeds: $('trickest-seeds').value.split(/\r?\n/).map(value => value.trim()).filter(Boolean),
      cloud_approved: true, client_signoff: $('trickest-signoff').value.trim(), timeout: number('w-timeout')
    });
  });
  bind('dag-run', () => perform(null, 'run-dag', { path: $('dag-path').value.trim() }));
  syncClearButtons();
}
function initialise() {
  bindStaticEvents();
  renderShell();
  renderWorkflow();
  applyRoute().catch(error => { if (!(error instanceof StaleResponse)) message(error.message || text(error), false); });
  reloadWorkspaceClients().then(() => refresh()).then(() => onPageEnter(state.page)).catch(error => {
    if (!(error instanceof StaleResponse)) message(error.message || text(error), false);
  });
  setInterval(() => { if (!document.hidden) refresh(); }, 5000);
  // A background tab pauses the interval; refresh at once when the operator
  // returns instead of showing a job state from before they left.
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
  window.addEventListener('focus', () => refresh());
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initialise);
else initialise();
