"""Traffic contracts and effective limits; absence of a counter is not zero traffic."""

PROTOCOL_TOOLS = frozenset({'nmap', 'naabu', 'masscan', 'rustscan', 'cero', 'tlsx',
                            'testssl', 'sslyze', 'sslscan', 'puredns', 'shuffledns', 'dnsx',
                            'dmarc-recon', 'ws-fuzz'})
PASSIVE_TOOLS = frozenset({'subfinder', 'assetfinder', 'gau', 'waybackurls', 'amass',
                           'asnmap', 'urlfinder', 'waymore', 'ctfr', 'github-subdomains'})
LOCAL_TOOLS = frozenset({'dnsgen', 'alterx', 'gitleaks', 'trufflehog', 'openintel-subs'})
NO_NATIVE_CONTROLS = {
    'ctfr': 'This binary exposes only target/output flags, which Warden manages. Use the job timeout.',
    'kxss': 'This binary has no native tunable flags. Use scoped URL input and the shared meter/job limits.',
    'deep-crawler': 'Crawl bounds (max_urls, max_runtime, concurrency, rate, request timeout) are Warden options mapped by the bridge; no extra native flags are exposed.',
    'sstimap': 'Runs in predetermined detection mode; use the scoped URL, job timeout and shared HTTP meter. No extra native flags are exposed.',
    'dmarc-recon': 'This script exposes only the domain and dmarc_db path, which Warden manages. Use the job timeout.',
    'openintel-subs': 'Reads a local SQLite snapshot only, with no native tunable flags and no target traffic. Use the job timeout.',
    'httpx-waf': 'Warden maps rate and concurrency (-rl/-t) plus the shared proxy and preset controls; the WAF label comes from the patched build itself, not from a shown switch.',
    'tracking-relations': 'This script exposes only the fetched URL and the shared meter proxy. Use the job timeout and shared HTTP meter.',
    'xss-chrome': 'Parameter, payload and page-timeout bounds are Warden options mapped by the adapter; the browser requests pass through the shared meter. No extra native flags are exposed.',
    'js-analyze': 'Fetches and captures JavaScript through the scoped bridge and shared meter; bounds are Warden options, with no extra native flags exposed.',
    'framework-playbooks': 'Probes reviewed framework discovery paths through the scoped bridge and shared meter; bounds are Warden options, with no extra native flags exposed.',
    'git-dumper': 'Probes reviewed .git paths through the scoped bridge and shared meter; bounds are Warden options, with no extra native flags exposed.',
    'githack': 'Probes reviewed .git source-recovery paths through the scoped bridge and shared meter; bounds are Warden options, with no extra native flags exposed.',
    'github-subdomains': 'Queries GitHub code search; the token comes from Warden secrets or GITHUB_TOKEN/GH_TOKEN and is never a job option. Missing token blocks launch; use the job timeout and scope.',
    'ws-fuzz': 'Bounded WebSocket probe with reviewed GraphQL messages; scope is pinned by the adapter and messages are capped. Bidirectional WebSocket frames are not counted by the HTTP request meter.',
}
LIMIT_FIELDS = frozenset({'threads', 'ports', 'depth', 'retries', 'native_timeout', 'native_timeout_ms',
    'read_timeout', 'connect_timeout', 'max_time', 'native_max_time', 'crawl_duration', 'delay_ms', 'receive_wait',
    'delay_seconds', 'packet_rate', 'max_retries', 'native_host_timeout', 'max_parallelism',
    'scan_delay_ms', 'top_ports', 'exclude_ports', 'wildcard_threads', 'wildcard_tests', 'wildcard_batch',
    'batch_size', 'result_limit', 'max_results', 'page_size_kb', 'chunk_size', 'maximum_response_size',
    'max_host_errors', 'cipher_concurrency', 'openssl_timeout', 'poll_interval', 'resumption_attempts'})
BASE_LIMITS = {
    'subfinder': {'provider_requests_per_second': '-rl'},
    'gau': {'threads': '--threads', 'native_timeout': '--timeout'},
    'whatweb': {'threads': '--max-threads'},
    'dnsx': {'dns_queries_per_second': '-rl', 'threads': '-t'},
    'naabu': {'port_scan_packets_per_second': '-rate', 'threads': '-c', 'ports': '-p'},
    'masscan': {'port_scan_packets_per_second': '--rate', 'ports': '-p'},
    'nmap': {'port_scan_packets_per_second': '--max-rate', 'port_scan_retransmissions': '--max-retries',
             'native_host_timeout': '--host-timeout', 'port_discovery_parallelism': '--max-parallelism',
             'port_scan_delay': '--scan-delay', 'service_probe_intensity': '--version-intensity',
             'ports': '-p', 'top_ports': '--top-ports'},
    'rustscan': {'threads': '-b', 'ports': '-p'},
    'puredns': {'dns_queries_per_second': '--rate-limit', 'trusted_dns_queries_per_second': '--rate-limit-trusted', 'threads': '--threads'},
    'shuffledns': {'threads': '-t'}, 'gospider': {'threads': '-c', 'depth': '-d', 'delay_seconds': '-k'},
    'hakrawler': {'threads': '-t', 'depth': '-d'},
    'testssl': {'native_timeout': '--socket-timeout', 'openssl_timeout': '--openssl-timeout'},
    'subzy': {'threads': '--concurrency', 'native_timeout': '--timeout'},
    'urlfinder': {'provider_requests_per_second': '-rl'},
    'nomore403': {'threads': '--max-goroutines', 'delay_ms': '--delay'},
}


def contract(tool):
    from .adapters.registry import get
    from .core import Controller
    spec = getattr(get(tool), 'spec', None)
    blocked = getattr(spec, 'blocked_reason', '')
    if blocked:
        mode, note = 'blocked', blocked
    elif Controller._uses_meter(tool):
        mode, note = 'shared-http-meter', 'HTTP requests pass through the shared scope-gated request meter.'
    elif tool in PROTOCOL_TOOLS:
        mode, note = 'native-protocol', 'Native protocol limits; HTTP requests and packets are not measured.'
        if tool == 'nmap':
            note += ' Nmap max-rate/parallelism apply to port discovery, not service-probe HTTP traffic.'
        elif tool == 'naabu':
            note += ' Native packet rate controls the port scan, not service-probe requests. Optional service detection uses a bounded Nmap child scan on discovered ports.'
        elif tool in {'rustscan', 'shuffledns', 'cero', 'tlsx', 'sslyze', 'sslscan', 'testssl'}:
            note += ' Concurrency/timeouts/delays are native controls, not a guaranteed aggregate RPS.'
    elif tool in PASSIVE_TOOLS:
        mode, note = 'passive-provider', 'Queries third-party providers; no shared HTTP request measurement. Native controls apply where supported.'
        if tool == 'amass':
            note += ' This adapter runs Amass in passive-only mode; active/brute expansion and DNS resolution are disabled.'
    elif tool in LOCAL_TOOLS:
        mode, note = 'local-processing', 'Local input processing; job deadlines bound runtime. No network-request counter is available.'
    elif tool == 'interactsh-client':
        mode, note = 'external-listener', 'Registers and polls an external callback provider until explicitly stopped; polling interval is not an aggregate RPS meter.'
    else:
        mode, note = 'unclassified', 'This integration has no reviewed traffic contract; no measured request count is claimed.'
    return {'mode': mode, 'http_requests_measured': mode == 'shared-http-meter', 'note': note,
            'native_controls_note': NO_NATIVE_CONTROLS.get(tool, '')}


def _scalar(command, flag):
    for index, token in enumerate(command):
        if token.startswith(flag + '='):
            return token[len(flag) + 1:]
        if token == flag and index + 1 < len(command):
            return command[index + 1]
    return None


def native_limits(tool, command):
    from .adapters.native_options import NATIVE_OPTIONS

    fields = dict(BASE_LIMITS.get(tool, {}))
    fields.update({key: rule.flag for key, rule in NATIVE_OPTIONS.get(tool, {}).items()
                   if key in LIMIT_FIELDS and rule.style not in {'switch', 'inverse_switch', 'choice_switch'}})
    limits = {key: value for key, flag in fields.items() if (value := _scalar(command, flag)) is not None}
    if tool == 'nmap' and '-sV' in command:
        limits.setdefault('service_probe_intensity', '7 (native default)')
    if tool == 'sslyze' and '--slow_connection' in command:
        limits['connection_mode'] = 'slow'
    return limits


def describe(job):
    result = contract(job.tool)
    if getattr(job, 'use_meter', None) is True:
        result = {**result, 'mode': 'shared-http-meter', 'http_requests_measured': True,
                  'note': 'HTTP requests pass through the explicitly selected shared request meter.'}
    if getattr(job, 'native_mode', False):
        result = {**result, 'mode': 'native', 'http_requests_measured': False,
                  'note': 'Native tool execution; shared HTTP request measurement is disabled.'}
    measured = result['http_requests_measured']
    limits = native_limits(job.tool, job.command)
    if measured:
        limits['requests_per_second'] = job.rate
    service_limits = {}
    if job.tool == 'naabu' and (profile := _scalar(job.command, '-nmap-cli')):
        import shlex

        service_limits = native_limits('nmap', shlex.split(profile))
    return {**result, 'http_requests': (job.meter.requests if job.meter is not None else job.requests_sent) if measured else None,
            'limits': limits,
            'service_probe_limits': service_limits,
            'process_limits': {key: job.options.get(key, default) for key, default in (('timeout', 3600), ('stall_timeout', 600))}
            if job.tool != 'interactsh-client' else {'until_stopped': True}}


def summary(tool):
    value = contract(tool)
    return f"Traffic: {value['mode']}. {value['note']}" + (' ' + value['native_controls_note'] if value['native_controls_note'] else '')


def progress_text(job):
    if job.get('progress_percent') is not None:
        return f"{job['progress_percent']}%"
    traffic = job.get('traffic', {})
    if traffic.get('http_requests_measured'):
        return f"{traffic.get('http_requests', 0)} req/{job.get('lines', 0)} ln"
    return f"{traffic.get('mode', 'activity')}/{job.get('lines', 0)} ln"
