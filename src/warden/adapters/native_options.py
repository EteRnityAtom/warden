"""Reviewed native controls, derived from the installed binaries' own help.

Keep target, transport, output and detection boundaries in the owning adapter.
This table only adds scalar controls with a known argument/value contract.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .options import OPTION_META, OptionMeta


@dataclass(frozen=True)
class NativeOption:
    flag: str
    meta: OptionMeta
    grammar: str = ''
    style: str = 'value'

    def flags(self):
        if self.style == 'choice_switch':
            return tuple(self.flag.format(value=value) for value in self.meta.choices)
        if self.flag:
            return (self.flag,)
        return (tuple('-' + value for value in ('a', 'aaaa', 'cname', 'mx', 'ns', 'txt', 'soa', 'ptr', 'srv', 'caa'))
                if self.style == 'dns_records' else ())


def integer(flag, label, maximum=300, minimum=1, style='value'):
    return NativeOption(flag, OptionMeta('int', label, minimum=minimum, maximum=maximum,
                                       help=f'Native {flag}; independent of the Warden job timeout.'), style=style)


def boolean(flag, label):
    return NativeOption(flag, OptionMeta('bool', label, help=f'Native {flag}.'), style='switch')


def csv(flag, label, grammar='names', style='value'):
    return NativeOption(flag, OptionMeta('str', label + ' (comma-separated)', help=f'Native {flag}.'), grammar, style)


def choice(flag, label, choices):
    return NativeOption(flag, OptionMeta('choice', label, choices=choices, help=f'Native {flag}.'))


def timeout(flag='--timeout'):
    return integer(flag, 'Native request/connection timeout (seconds)')


def retry(flag='--retries'):
    return integer(flag, 'Native retries', maximum=5, minimum=0)


def threads(flag):
    return NativeOption(flag, OPTION_META['threads'])


def ports(flag):
    return NativeOption(flag, OPTION_META['ports'], 'ports')


def depth(flag):
    return NativeOption(flag, OPTION_META['depth'])


NATIVE_OPTIONS = {
    'assetfinder': {'include_related_assets': NativeOption('-subs-only', OptionMeta('bool', 'Include related passive-provider results (scope filtered)'), style='inverse_switch')},
    'waybackurls': {'include_subdomains': NativeOption('-no-subs', OptionMeta('bool', 'Include passive archive subdomains'), style='inverse_switch')},
    'subfinder': {'sources': csv('-s', 'Include sources'), 'exclude_sources': csv('-es', 'Exclude sources'),
                  'recursive_sources': boolean('-recursive', 'Use recursive-capable sources'),
                  'native_timeout': timeout('-timeout'), 'max_time': integer('-max-time', 'Enumeration duration (minutes)', 120),
                  'max_results': integer('-mr', 'Maximum results per source', 100000)},
    'httpx': {'native_timeout': timeout('-timeout'), 'retries': retry('-retries'),
              'match_codes': csv('-mc', 'Match HTTP status codes', 'status'),
              'filter_codes': csv('-fc', 'Exclude HTTP status codes', 'status'),
              'title': boolean('-title', 'Collect page title'), 'tech_detect': boolean('-td', 'Detect web technology'),
              'status_code': boolean('-sc', 'Include HTTP status'), 'content_length': boolean('-cl', 'Include content length'),
              'web_server': boolean('-server', 'Include web server'), 'response_time': boolean('-rt', 'Include response timing'),
              'maximum_response_size': integer('-rstr', 'Maximum response bytes to read', 25000000),
              # These three are command-level presets rather than one native
              # switch. They are expanded in core's reviewed HTTPX builder.
              'haddix_preset': NativeOption('', OptionMeta('bool', 'Haddix wide-probe preset',
                  help='Adds -sc -title -cl -server -asn -location -fr -pa and the selected ports (default: common alternate web ports).'), style='preset'),
              'gate_probe': NativeOption('', OptionMeta('bool', 'Alive-gate wide probe',
                  help='The wide probe without -pa all-IP dialing: -sc -title -cl -server -asn -location -fr and the selected ports (default: common alternate web ports).'), style='preset'),
              'body_hash': NativeOption('', OptionMeta('bool', 'Record SHA-256 body hash',
                  help='Adds native -hash sha256 so continuous monitoring can detect a changed JavaScript/HTML body at the same URL.'), style='preset'),
              'screenshot': NativeOption('', OptionMeta('bool', 'Capture headless screenshots',
                  help='Adds native -ss and persists screenshots for the Results gallery; requires a Chrome/Chromium runtime.'), style='preset')},
    'ffuf': {'extensions': csv('-e', 'File extensions', 'extensions'),
             'match_regex': NativeOption('-mr', OptionMeta('str', 'Match response regular expression')),
             'filter_regex': NativeOption('-fr', OptionMeta('str', 'Exclude response regular expression')),
             'filter_mode': choice('-fmode', 'Combine filters', ('and', 'or')),
             'match_time': NativeOption('-mt', OptionMeta('str', 'Match response time (>100 or <100 ms)'), 'time_compare'),
             'filter_time': NativeOption('-ft', OptionMeta('str', 'Exclude response time (>100 or <100 ms)'), 'time_compare'),
             'request_delay': NativeOption('-p', OptionMeta('str', 'Request delay in seconds (0.1 or 0.1-2.0)'), 'delay_range'),
             'ignore_wordlist_comments': boolean('-ic', 'Ignore wordlist comments'),
             'dirsearch_wordlist': boolean('-D', 'Dirsearch wordlist compatibility mode'),
             'stop_on_all_errors': boolean('-sa', 'Stop on all error cases'),
             'native_max_job_time': integer('-maxtime-job', 'Native duration per job (seconds)', 86400),
             'match_codes': csv('-mc', 'Match HTTP status codes', 'status_all'),
             'filter_codes': csv('-fc', 'Exclude HTTP status codes', 'status'),
             'filter_size': csv('-fs', 'Exclude response sizes', 'counts'),
             'filter_words': csv('-fw', 'Exclude response word counts', 'counts'),
             'filter_lines': csv('-fl', 'Exclude response line counts', 'counts'),
             'match_size': csv('-ms', 'Match response sizes', 'counts'),
             'match_words': csv('-mw', 'Match response word counts', 'counts'),
             'match_lines': csv('-ml', 'Match response line counts', 'counts'),
             'native_timeout': timeout('-timeout'), 'autocalibration': boolean('-ac', 'Calibrate response filters'),
             'matcher_mode': choice('-mmode', 'Combine matchers', ('and', 'or')),
             'native_max_time': integer('-maxtime', 'Native process duration (seconds)', 86400),
             'stop_on_errors': boolean('-se', 'Stop on spurious errors'),
             'stop_on_forbidden': boolean('-sf', 'Stop when over 95% of responses are forbidden')},
    'nuclei': {'native_timeout': timeout('-timeout'), 'retries': retry('-retries'),
               'severity': csv('-severity', 'Include severities', 'severity'),
               'tags': csv('-tags', 'Include template tags'),
               'exclude_tags': csv('-etags', 'Exclude template tags'),
               'exclude_severity': csv('-es', 'Exclude severities', 'severity'),
               'max_host_errors': integer('-mhe', 'Maximum host errors', 1000)},
    'katana': {'native_timeout': timeout('-timeout'), 'retries': retry('-retry'),
               'crawl_duration': integer('-ct', 'Crawl duration (seconds)', 86400, style='seconds'),
               'ignore_query_variants': boolean('-iqp', 'Deduplicate query-value variants'),
               'disable_unique_filter': boolean('-duf', 'Retain URLs whose response content duplicates another page'),
               'match_extensions': csv('-em', 'Match output extensions', 'extensions'),
               'exclude_extensions': csv('-ef', 'Exclude output extensions', 'extensions'),
               'crawl_strategy': choice('-s', 'Crawl order', ('depth-first', 'breadth-first')),
               'maximum_response_size': integer('-mrs', 'Maximum response bytes to read', 25000000)},
    'gau': {'native_timeout': timeout('--timeout'), 'retries': retry(),
            'providers': csv('--providers', 'Archive providers', 'gau_providers'),
            'match_codes': csv('--mc', 'Match HTTP status codes', 'status'),
            'filter_codes': csv('--fc', 'Exclude HTTP status codes', 'status'),
            'exclude_extensions': csv('--blacklist', 'Exclude extensions', 'extensions'),
            'collapse_parameters': boolean('--fp', 'Collapse parameter variants'),
            'include_subdomains': boolean('--subs', 'Include passive archive subdomains'),
            'from_date': NativeOption('--from', OptionMeta('str', 'Archive start month (YYYYMM)'), 'month'),
            'to_date': NativeOption('--to', OptionMeta('str', 'Archive end month (YYYYMM)'), 'month')},
    'dnsx': {'retries': integer('-retry', 'DNS attempts (at least one)', 5),
              'native_timeout': integer('-timeout', 'DNS query timeout (seconds)', style='seconds'),
              'resolvers': NativeOption('-r', OPTION_META['resolvers']),
              'record_types': csv('', 'DNS record types', 'dns_records', 'dns_records')},
    'naabu': {'retries': retry('-retries'),
              'packet_rate': integer('-rate', 'Native port scan packets/second', 100000),
              'tcp_scan': choice('-s', 'Native TCP scan type', ('c', 's')),
              'service_detection': NativeOption('-nmap-cli', OptionMeta('bool', 'Detect services using bounded Nmap probes on open ports'), style='naabu_service'),
              'service_versions': NativeOption('-nmap-cli', OptionMeta('bool', 'Probe service versions (requires service detection)'), style='naabu_service'),
              'version_intensity': NativeOption('-nmap-cli', OptionMeta('int', 'Service probe intensity (requires service detection)', minimum=0, maximum=9), style='naabu_service'),
              'native_timeout_ms': integer('-timeout', 'Native connection timeout (milliseconds)', 300000, style='milliseconds'),
              'exclude_ports': ports('-exclude-ports'), 'verify_ports': boolean('-verify', 'Verify discovered TCP ports')},
    'whatweb': {'native_timeout': timeout('--open-timeout'), 'read_timeout': timeout('--read-timeout'),
                'plugins': csv('--plugins', 'Installed fingerprint plugins')},
    'amass': {'sources': csv('-include', 'Include passive sources'),
              'exclude_sources': csv('-exclude', 'Exclude passive sources'),
              'max_time': integer('-timeout', 'Enumeration duration (minutes)', 120)},
    'puredns': {'wildcard_tests': integer('--wildcard-tests', 'Wildcard detection tests', 20),
                'wildcard_batch': integer('--wildcard-batch', 'Wildcard batch size', 100000)},
    'shuffledns': {'retries': retry('-retries'), 'wildcard_threads': integer('-wt', 'Concurrent wildcard checks', 100),
                   'strict_wildcard': boolean('-sw', 'Check wildcards on every result'),
                   'batch_size': integer('-batch-size', 'Input chunk size', 1000000)},
    'dnsgen': {'wordlist': NativeOption('-w', OPTION_META['wordlist']),
               'minimum_word_length': integer('-l', 'Minimum extracted word length', 100),
               'fast': boolean('-f', 'Fast permutation generation')},
    'alterx': {'result_limit': integer('-limit', 'Maximum generated permutations', 100000, minimum=0),
               'enrich': boolean('-en', 'Enrich words from the input seed')},
    'asnmap': {'threads': threads('-t')},
    'tlsx': {'threads': threads('-c'), 'native_timeout': timeout('-timeout'), 'retries': retry('-retry'),
              'min_tls_version': choice('-min-version', 'Minimum TLS version', ('ssl30', 'tls10', 'tls11', 'tls12', 'tls13')),
              'max_tls_version': choice('-max-version', 'Maximum TLS version', ('ssl30', 'tls10', 'tls11', 'tls12', 'tls13')),
              'verify_cert': boolean('-vc', 'Verify server certificate'),
              'tls_versions': boolean('-ve', 'Enumerate supported TLS versions'),
              'cipher_enum': boolean('-ce', 'Enumerate supported TLS ciphers'),
              'cipher_concurrency': integer('-cec', 'Concurrent cipher checks per target', 20),
              'delay_ms': integer('-delay', 'Delay per worker connection (milliseconds)', 60000, minimum=0, style='milliseconds'),
              'include_certificate': boolean('-cert', 'Include PEM certificate in JSON'),
              'include_chain': boolean('-tc', 'Include TLS chain in JSON')},
    'urlfinder': {'sources': csv('-s', 'Include archive sources'), 'exclude_sources': csv('-es', 'Exclude archive sources'),
                  'native_timeout': timeout('-timeout'), 'max_time': integer('-max-time', 'Enumeration duration (minutes)', 120)},
    'waymore': {'native_timeout': timeout('-t'), 'retries': retry('-r'),
                'result_limit': integer('-l', 'Maximum archive results', 100000),
                'no_subdomains': boolean('-n', 'Only query the apex archive host'),
                'match_codes': csv('-mc', 'Match HTTP status codes', 'status'),
                'filter_codes': csv('-fc', 'Exclude HTTP status codes', 'status')},
    'gospider': {'depth': depth('-d'), 'native_timeout': timeout('-m'),
                 'delay_seconds': integer('-k', 'Delay between requests (seconds)', 60, minimum=0),
                 'sitemap': boolean('--sitemap', 'Crawl the scoped sitemap')},
    'hakrawler': {'depth': depth('-d'), 'threads': threads('-t'), 'native_timeout': timeout('-timeout'),
                  'page_size_kb': integer('-size', 'Page size limit (KB)', 25000),
                  'unique_urls': boolean('-u', 'Only emit unique URLs')},
    'nmap': {'service_detection': boolean('-sV', 'Detect service/product versions (native TCP/TLS probes)'),
              'version_intensity': integer('--version-intensity', 'Service probe intensity (requires service detection)', 9, minimum=0),
              'top_ports': integer('--top-ports', 'Number of most common TCP ports (instead of explicit ports)', 1000),
              'max_parallelism': integer('--max-parallelism', 'Maximum outstanding port-discovery probes', 100),
              'max_retries': integer('--max-retries', 'Maximum probe retransmissions', 5, minimum=0),
              'packet_rate': integer('--max-rate', 'Maximum packet rate (packets/sec)', 100000),
              'native_host_timeout': integer('--host-timeout', 'Native host timeout (seconds)', 86400, style='seconds'),
              'scan_delay_ms': integer('--scan-delay', 'Delay between probes (milliseconds)', 60000, minimum=0, style='milliseconds'),
              'exclude_ports': ports('--exclude-ports')},
    'rustscan': {'native_timeout_ms': integer('--timeout', 'Port timeout (milliseconds)', 300000),
                 'retries': integer('--tries', 'Native attempts', 5),
                 'exclude_ports': ports('--exclude-ports'),
                 'scan_order': choice('--scan-order', 'Port scan order', ('serial', 'random'))},
    'feroxbuster': {'depth': depth('--depth'), 'native_timeout': timeout('--timeout'),
                    'extensions': csv('--extensions', 'File extensions', 'extensions', 'repeat'),
                    'match_codes': csv('--status-codes', 'Match HTTP status codes', 'status', 'repeat'),
                    'filter_codes': csv('--filter-status', 'Exclude HTTP status codes', 'status', 'repeat'),
                    'filter_size': csv('--filter-size', 'Exclude response sizes', 'counts', 'repeat'),
                    'filter_words': csv('--filter-words', 'Exclude response word counts', 'counts', 'repeat'),
                    'filter_lines': csv('--filter-lines', 'Exclude response line counts', 'counts', 'repeat')},
    'dirsearch': {'native_timeout': timeout('--timeout'), 'retries': retry('--retries'),
                  'force_extensions': boolean('-f', 'Apply extensions without a %EXT% wordlist marker'),
                  'extensions': csv('-e', 'File extensions', 'extensions'),
                  'match_codes': csv('--include-status', 'Match HTTP status codes', 'status'),
                  'filter_codes': csv('--exclude-status', 'Exclude HTTP status codes', 'status'),
                  'minimum_response_size': integer('--min-response-size', 'Minimum response bytes', 25000000, minimum=0),
                  'maximum_response_size': integer('--max-response-size', 'Maximum response bytes', 25000000)},
    'gobuster': {'native_timeout': integer('--timeout', 'Native request timeout (seconds)', style='seconds'),
                 'extensions': csv('--extensions', 'File extensions', 'extensions'),
                 'match_codes': csv('--status-codes', 'Match HTTP status codes', 'status'),
                 'filter_codes': csv('--status-codes-blacklist', 'Exclude HTTP status codes', 'status'),
                 'filter_size': csv('--exclude-length', 'Exclude response sizes', 'counts'),
                 'add_slash': boolean('--add-slash', 'Append slash to paths'),
                 'retry_timeouts': boolean('--retry', 'Retry request timeouts'),
                 'retries': retry('--retry-attempts')},
    'wfuzz': {'native_timeout': timeout('--req-delay'), 'connect_timeout': timeout('--conn-delay'),
               'match_codes': csv('--sc', 'Match HTTP status codes', 'status'),
               'filter_codes': csv('--hc', 'Exclude HTTP status codes', 'status'),
               'filter_words': csv('--hw', 'Exclude response word counts', 'counts'),
               'filter_lines': csv('--hl', 'Exclude response line counts', 'counts'),
               'filter_size': csv('--hh', 'Exclude response character counts', 'counts')},
    'arjun': {'stable_mode': boolean('--stable', 'Stable probing (random 3–9 second delay, one worker)'),
               'native_timeout': timeout('-T'), 'chunk_size': integer('-c', 'Parameters per request', 1000),
               'delay_seconds': integer('-d', 'Delay between requests (seconds)', 60, minimum=0),
               'parameter_casing': choice('--casing', 'Parameter casing', ('like_this', 'likeThis', 'likethis'))},
    'x8': {'native_timeout': timeout('--timeout'),
            'delay_ms': integer('-d', 'Delay between requests (milliseconds)', 60000, minimum=0),
            'depth': depth('--recursion-depth'),
            'reflected_only': boolean('--reflected-only', 'Only report reflected parameters'),
            'strict': boolean('--strict', 'Require distinct response changes')},
    'linkfinder': {'native_timeout': timeout('-t')},
    'secretfinder': {'ignore_url_text': NativeOption('-g', OptionMeta('str', 'Skip JS URLs containing text')),
                     'only_url_text': NativeOption('-n', OptionMeta('str', 'Only process JS URLs containing text'))},
    # Apply timeout to both the mediated fetch and native local-document client.
    'subjs': {'threads': threads('-c'), 'native_timeout': timeout('-t')},
    'dalfox': {'threads': threads('--worker'), 'native_timeout': timeout('--timeout'),
                'delay_ms': integer('--delay', 'Delay between requests (milliseconds)', 60000, minimum=0),
                'parameters': csv('-p', 'Parameters to test', 'parameters'),
                'ignore_parameters': csv('--ignore-param', 'Parameters to ignore', 'parameters'),
                'skip_mining': boolean('--skip-mining-all', 'Skip parameter mining'),
                'mining_dom': boolean('--mining-dom', 'Mine DOM parameters'),
                'mining_dict': boolean('--mining-dict', 'Mine dictionary parameters'),
                'deep_domxss': boolean('--deep-domxss', 'Deep DOM XSS testing (slower)'),
                'waf_evasion': boolean('--waf-evasion', 'Slow down when a WAF is detected'),
                'skip_bav': boolean('--skip-bav', 'Skip basic another-vulnerability analysis'),
                # v2 verifies findings in a headless browser and panics inside
                # chromedp when it cannot allocate one, losing the whole scan.
                # v3 has no such switch, so its argv must stay as it is.
                'skip_headless': NativeOption(
                    '--skip-headless',
                    OptionMeta('bool', 'Skip the headless browser step (v2 only)',
                               help='dalfox v2 only: skips the headless verification step, which '
                                    'panics inside chromedp when no browser can be allocated. '
                                    'v3 has no such switch, so its argv is unchanged.'),
                    style='switch')},
    'sqlmap': {'threads': integer('--threads', 'Concurrent HTTP requests', 10),
                'native_timeout': timeout('--timeout'), 'retries': retry(),
                'delay_seconds': integer('--delay', 'Delay between requests (seconds)', 60, minimum=0),
                'parameters': csv('-p', 'Parameters to test', 'parameters'),
                'level': integer('--level', 'Test level (1–5: more payloads/boundaries)', 5),
                'risk': integer('--risk', 'Risk of tests (1–3: heavier payloads)', 3),
                'random_agent': boolean('--random-agent', 'Randomize the HTTP User-Agent'),
                'dbms': choice('--dbms', 'DBMS hint', ('mysql', 'mariadb', 'postgresql', 'mssql', 'oracle', 'sqlite')),
                'technique': NativeOption('--technique', OptionMeta('str', 'SQL injection techniques (B/E/U/S/T/Q)'), 'sql_techniques')},
    'ghauri': {'threads': integer('--threads', 'Concurrent HTTP requests', 10),
                'native_timeout': timeout('--timeout'), 'retries': retry(),
                'delay_seconds': integer('--delay', 'Delay between requests (seconds)', 60, minimum=0),
                'parameters': csv('-p', 'Parameters to test', 'parameters'),
                'level': integer('--level', 'Test level (1–3)', 3),
                'random_agent': boolean('--random-agent', 'Randomize the HTTP User-Agent'),
                'dbms': choice('--dbms', 'DBMS hint', ('mysql', 'mariadb', 'postgresql', 'mssql', 'oracle', 'sqlite'))},
    'commix': {'native_timeout': timeout('--timeout'), 'retries': retry(),
                'delay_seconds': integer('--delay', 'Delay between requests (seconds)', 60, minimum=0),
                'parameters': csv('-p', 'Parameters to test', 'parameters'),
                'level': integer('--level', 'Test level (1–3)', 3),
                'random_agent': boolean('--random-agent', 'Randomize the HTTP User-Agent')},
    'crlfuzz': {'threads': threads('-c')},
    'graphw00f': {'native_timeout': timeout('-T'), 'fingerprint': boolean('-f', 'Fingerprint detected GraphQL technology')},
    'wafw00f': {'native_timeout': timeout('-T'), 'find_all': boolean('-a', 'Find all matching WAF signatures')},
    'testssl': {'native_timeout': timeout('--socket-timeout'), 'openssl_timeout': timeout('--openssl-timeout'),
                'server_defaults': boolean('-S', 'Collect server defaults and certificate'),
                'server_preference': boolean('-P', 'Collect preferred protocol and cipher')},
    'sslyze': {'slow_connection': boolean('--slow_connection', 'Reduce TLS connection concurrency'),
               'tls12': boolean('--tlsv1_2', 'Check TLS 1.2 support'), 'tls13': boolean('--tlsv1_3', 'Check TLS 1.3 support'),
               'certificate_info': boolean('--certinfo', 'Analyze certificate trust and validity'),
               'compression': boolean('--compression', 'Check TLS compression support'),
               'session_resumption': boolean('--resum', 'Check session resumption'),
               'resumption_attempts': integer('--resum_attempts', 'Session resumption attempts (requires resumption)', 20),
               'starttls': choice('--starttls', 'STARTTLS protocol', ('smtp', 'xmpp', 'xmpp_server', 'pop3', 'imap', 'ftp', 'ldap', 'rdp', 'postgres'))},
    'sslscan': {'native_timeout': integer('--timeout', 'Native socket timeout (seconds)', style='equals'),
                 'connect_timeout': integer('--connect-timeout', 'Native connect timeout (seconds)', style='equals'),
                 'delay_ms': integer('--sleep', 'Delay between TLS connections (milliseconds)', 60000, minimum=0, style='equals'),
                 'tls_version': NativeOption('--{value}', OptionMeta('choice', 'TLS cipher version to test', choices=('tls10', 'tls11', 'tls12', 'tls13', 'tlsall')), style='choice_switch'),
                 'show_certificate': boolean('--show-certificate', 'Collect certificate details'),
                 'show_chain': boolean('--show-certificates', 'Collect certificate chain'),
                 'handshake_times': boolean('--show-times', 'Include TLS handshake timing'),
                 'skip_cipher_suites': boolean('--no-ciphersuites', 'Skip cipher suite enumeration')},
    'interactsh-client': {'poll_interval': integer('-pi', 'Interaction polling interval (seconds)', 3600)},
    'nomore403': {'native_timeout_ms': integer('--timeout', 'Native timeout (milliseconds)', 300000),
                 'techniques': csv('--technique', 'Read-oriented bypass techniques', 'bypass_techniques')},
    'subzy': {'threads': threads('--concurrency'), 'native_timeout': timeout('--timeout')},
    'cero': {'threads': threads('-c'), 'ports': ports('-p'), 'native_timeout': timeout('-t')},
    'masscan': {'interface': NativeOption('-e', OptionMeta('str', 'Network interface'), 'interface'),
                'receive_wait': integer('--wait', 'Receive wait after sending (seconds)', 300, minimum=0)},
    'kiterunner': {'threads': threads('--max-connection-per-host'),
                    'native_timeout': integer('--timeout', 'Native request timeout (seconds)', style='seconds'),
                    'delay_ms': integer('--delay', 'Delay per host (milliseconds)', 60000, minimum=0, style='milliseconds')},
    'smuggler': {'native_timeout': timeout('-t'), 'stop_after_hit': boolean('-x', 'Stop after the first candidate')},
    'cloud_enum': {'threads': threads('-t'), 'quick_scan': boolean('-qs', 'Disable mutations and second-level scans'),
                    'disable_aws': boolean('--disable-aws', 'Disable AWS checks'),
                    'disable_azure': boolean('--disable-azure', 'Disable Azure checks'),
                    'disable_gcp': boolean('--disable-gcp', 'Disable GCP checks')},
}


def validate(tool: str, options: dict):
    from pathlib import Path

    from warden.core import Rejected, validated_ports

    if tool in {'feroxbuster', 'gobuster'} and 'match_codes' in options and 'filter_codes' in options:
        raise Rejected('Choose either matching status codes or excluded status codes for this tool, not both')
    if tool == 'nmap':
        if 'version_intensity' in options and options.get('service_detection') is not True:
            raise Rejected('Enable service detection before setting version intensity')
        if 'ports' in options and 'top_ports' in options:
            raise Rejected('Choose explicit ports or top ports, not both')
    if tool == 'naabu' and options.get('service_versions') and not options.get('service_detection'):
        raise Rejected('Enable service detection before requesting service versions')
    if tool == 'naabu' and 'version_intensity' in options and not options.get('service_detection'):
        raise Rejected('Enable service detection before setting version intensity')
    if tool == 'sslyze' and 'resumption_attempts' in options and not options.get('session_resumption'):
        raise Rejected('Enable session resumption before setting its attempt count')

    for key, rule in NATIVE_OPTIONS.get(tool, {}).items():
        if key not in options:
            continue
        value = rule.meta.validate(options[key])
        if rule.meta.kind == 'path' and not Path(value).is_file():
            raise Rejected(f'{rule.meta.label} must be an existing file')
        if rule.grammar == 'ports':
            validated_ports(value)
        elif rule.grammar == 'time_compare':
            if not re.fullmatch(r'[<>]\d{1,7}', value) or int(value[1:]) > 3000000:
                raise Rejected(f'{rule.flag} expects >N or <N milliseconds (maximum 3000000)')
        elif rule.grammar == 'sql_techniques':
            if not re.fullmatch(r'[BEUSTQ]{1,6}', value) or len(set(value)) != len(value):
                raise Rejected('SQL technique must use distinct letters from B, E, U, S, T, Q')
        elif rule.grammar == 'delay_range':
            from decimal import Decimal

            if not re.fullmatch(r'\d+(?:\.\d+)?(?:-\d+(?:\.\d+)?)?', value):
                raise Rejected(f'{rule.flag} expects seconds or a delay range, for example 0.1-2.0')
            delays = [Decimal(part) for part in value.split('-')]
            if not Decimal(0) <= delays[0] <= delays[-1] <= Decimal(60):
                raise Rejected('Request delay must be ordered and between 0 and 60 seconds')
        elif rule.grammar:
            items = value.split(',')
            if not 1 <= len(items) <= 100 or any(not item or len(item) > 128 for item in items):
                raise Rejected(f'Invalid {key} list')
            if rule.grammar in {'status', 'status_all', 'counts'}:
                if rule.grammar == 'status_all' and value == 'all':
                    continue
                ceiling = 599 if rule.grammar.startswith('status') else 2**31 - 1
                floor = 100 if rule.grammar.startswith('status') else 0
                for item in items:
                    if not re.fullmatch(r'\d+(?:-\d+)?', item):
                        raise Rejected(f'Invalid {key} range')
                    numbers = list(map(int, item.split('-')))
                    if not floor <= numbers[0] <= numbers[-1] <= ceiling:
                        raise Rejected(f'Invalid {key} range')
                if rule.style == 'repeat' and rule.grammar == 'counts' and any('-' in item for item in items):
                    raise Rejected('This tool requires individual counts, not ranges')
                if rule.style == 'repeat' and rule.grammar == 'status' and sum(
                        int(item.split('-')[-1]) - int(item.split('-')[0]) + 1 for item in items) > 100:
                    raise Rejected('Select at most 100 HTTP status codes for this tool')
            elif rule.grammar == 'month':
                if not re.fullmatch(r'\d{4}(?:0[1-9]|1[0-2])', value):
                    raise Rejected('Archive month must be YYYYMM')
            else:
                allowed = {'severity': {'info', 'low', 'medium', 'high', 'critical', 'unknown'},
                           'dns_records': {'a', 'aaaa', 'cname', 'mx', 'ns', 'txt', 'soa', 'ptr', 'srv', 'caa'},
                           'gau_providers': {'wayback', 'commoncrawl', 'otx', 'urlscan'},
                           'bypass_techniques': {'headers', 'endpaths', 'midpaths', 'double-encoding',
                                                 'unicode', 'path-case'}}.get(rule.grammar)
                pattern = r'[A-Za-z0-9_.\[\]-]+' if rule.grammar == 'parameters' else r'[A-Za-z0-9_.:-]+' if rule.grammar == 'interface' else r'[A-Za-z0-9_-]+'
                if rule.grammar == 'extensions':
                    pattern = r'\.?[A-Za-z0-9_-]+'
                if any(not re.fullmatch(pattern, item) or allowed is not None and item not in allowed for item in items):
                    raise Rejected(f'Invalid {key} list')
    if tool == 'gau' and options.get('from_date', '') > options.get('to_date', '999999'):
        raise Rejected('Archive start month must precede the end month')
    if tool == 'arjun':
        if (options.get('stable_mode') or options.get('delay_seconds', 0)) and options.get('threads', 1) > 1:
            raise Rejected('Arjun stable mode or delay forces one worker; select threads=1 or remove that control')
        if options.get('stable_mode') and options.get('delay_seconds', 0):
            raise Rejected('Arjun stable mode replaces the delay with a random 3–9 seconds; choose stable mode or an explicit delay')
    order = ['ssl30', 'tls10', 'tls11', 'tls12', 'tls13']
    if tool == 'tlsx' and 'min_tls_version' in options and 'max_tls_version' in options and order.index(options['min_tls_version']) > order.index(options['max_tls_version']):
        raise Rejected('Minimum TLS version must not exceed the maximum')
    if tool == 'dirsearch' and options.get('minimum_response_size', 0) > options.get('maximum_response_size', 25000000):
        raise Rejected('Minimum response size exceeds the maximum')


def dalfox_major() -> int:
    """The installed dalfox major, for the one switch only v2 defines."""
    from .attack import dalfox_major_version

    return dalfox_major_version()


def _remove(command, flag, takes_value=True):
    # Only reviewed scalar flags are replaced; never search/replace inside an
    # arbitrary target, body or user string.
    for index, token in enumerate(command[1:], 1):
        if token == flag:
            del command[index:index + (2 if takes_value else 1)]
            return
        if token.startswith(flag + '='):
            del command[index]
            return


def apply(tool: str, command: list[str], options: dict) -> list[str]:
    validate(tool, options)
    command = list(command)
    extra = []
    for key, rule in NATIVE_OPTIONS.get(tool, {}).items():
        if key not in options:
            continue
        value = options[key]
        if tool in {'gospider', 'hakrawler'} and key == 'depth' and value <= 0:
            # These crawlers advertise 0 as unlimited; map it to the bounded
            # depth 1 instead of letting a job recurse without a limit.
            value = 1
        if tool == 'dalfox' and key == 'skip_headless':
            # The dalfox argv builder owns this switch: v2 gets --skip-headless
            # by default (headless chromedp panics when no browser exists), v3
            # never gets it, and an explicit false stays respected.
            continue
        if tool == 'testssl' and key in {'native_timeout', 'openssl_timeout'}:
            # The installed build may predate these switches; omit rather than
            # abort the scan with "unrecognized option".
            from .attack import testssl_supports

            if not testssl_supports(rule.flag):
                continue
        if rule.style in {'naabu_service', 'preset'}:
            continue
        if rule.style == 'inverse_switch':
            _remove(command, rule.flag, takes_value=False)
            if not value:
                extra.append(rule.flag)
            continue
        if rule.style == 'choice_switch':
            extra.append(rule.flag.format(value=value))
            continue
        if rule.style == 'switch':
            if value:
                extra.append(rule.flag)
            continue
        if rule.style == 'dns_records':
            extra.extend('-' + record for record in value.split(','))
            continue
        _remove(command, rule.flag)
        if tool == 'httpx' and rule.grammar == 'status' and '-' in str(value):
            # httpx's -mc/-fc parse integers only: a range such as 100-599 is a
            # fatal error ("strconv.Atoi: invalid syntax"), while Warden's status
            # grammar accepts ranges. Spell the range out for this tool.
            codes = [str(code) for item in str(value).split(',')
                     for code in range(int(item.split('-')[0]), int(item.split('-')[-1]) + 1)]
            if len(codes) > 500:
                from warden.core import Rejected
                raise Rejected('Select at most 500 HTTP status codes for httpx')
            value = ','.join(codes)
        if rule.style == 'repeat':
            values = value.split(',')
            if rule.grammar == 'status':
                values = [str(code) for item in values for code in range(int(item.split('-')[0]), int(item.split('-')[-1]) + 1)]
                if len(values) > 100:
                    from warden.core import Rejected
                    raise Rejected('Select at most 100 HTTP status codes for this tool')
            elif rule.grammar == 'counts' and any('-' in item for item in values):
                from warden.core import Rejected
                raise Rejected('This tool requires individual counts, not ranges')
            for item in values:
                extra.extend([rule.flag, item])
        elif rule.style == 'equals':
            extra.append(rule.flag + '=' + str(value))
        else:
            suffix = 's' if rule.style == 'seconds' else 'ms' if rule.style == 'milliseconds' else ''
            extra.extend([rule.flag, str(value) + suffix])
    if tool == 'httpx' and options.get('tech_detect') is True:
        # -td is already in the reviewed base command; the structured true
        # option must not duplicate it when it is inserted below.
        _remove(command, '-td', takes_value=False)
    if tool == 'httpx' and options.get('tech_detect') is False:
        # An explicit false must remove the default detection switch.
        _remove(command, '-td', takes_value=False)
    if tool == 'subfinder' and options.get('sources') and '-all' in command:
        command.remove('-all')
    if tool == 'naabu' and options.get('service_detection'):
        import ipaddress

        # This Naabu build advertises -sD/-sV but rejects them as unimplemented.
        # Its reviewed Nmap integration accepts a fixed profile and returns
        # enriched JSON. Never accept arbitrary child commands from the caller.
        intensity = options.get('version_intensity', 2 if options.get('service_versions') else 0)
        host = command[command.index('-host') + 1] if '-host' in command else ''
        try:
            ipv6 = ' -6' if ipaddress.ip_address(host).version == 6 else ''
        except ValueError:
            ipv6 = ''
        extra.extend(['-nmap-cli', f'nmap -sT -Pn -n -sV{ipv6} --version-intensity {intensity}'])
    if tool == 'gobuster' and options.get('match_codes') and not options.get('filter_codes'):
        extra.extend(['--status-codes-blacklist', ''])
    # Go flag parsers stop at a positional target. Put options before it, and
    # after a fixed subcommand where one exists. amass runs through its Python
    # passive launcher: python -m warden.amass_passive enum <flags>.
    insertion = (4 if tool == 'amass' else
                 2 if tool in {'puredns', 'gobuster', 'dalfox', 'subzy', 'kiterunner'} else 1)
    if tool == 'arjun':
        # Arjun may run under its own interpreter through the compatibility
        # wrapper. Native flags belong to arjun, not to the Python interpreter.
        from .enum import arjun_launch

        prefix = arjun_launch()
        if prefix and command[:len(prefix)] == prefix:
            insertion = len(prefix)
    command[insertion:insertion] = extra
    if len(command) > 1000:
        from warden.core import Rejected
        raise Rejected('Too many native option arguments')
    return command
