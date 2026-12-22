"""Scoped FFUF templates. Payload content is interpreted by FFUF, never a shell."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from urllib.parse import unquote, urlsplit

KEYWORD = 'FUZZ'
LOCKED_WORDLIST = '@quick-hits'
LOCKED_THREADS = 1
FORBIDDEN_HEADERS = {'content-length', 'transfer-encoding', 'connection', 'proxy-authorization',
                     'proxy-connection', 'upgrade', 'authorization', 'cookie', 'x-api-key', 'api-key'}
_LOCKED_FLAGS = frozenset({'-w', '-t', '--wordlist', '--threads'})
_LOCKED_INLINE = ('--wordlist=', '--threads=', '-w=', '-t=')


def strip_locked_flags(tokens):
    """Remove native wordlist/thread flags so FFUF cannot widen its bounds."""
    result = []
    skip = False
    for token in tokens:
        if skip:
            skip = False
            continue
        if token in _LOCKED_FLAGS:
            skip = True
            continue
        if any(token.startswith(prefix) for prefix in _LOCKED_INLINE):
            continue
        if re.fullmatch(r'-t\d+', token):
            continue
        result.append(token)
    return result


def headers(options):
    from .core import Rejected

    text = options.get('headers', '[]')
    try:
        values = json.loads(text)
    except (ValueError, TypeError) as exc:
        raise Rejected('FFUF headers must be a JSON array, or use repeated native -H "Name: Value"') from exc
    if not isinstance(values, list) or len(values) > 32:
        raise Rejected('FFUF accepts at most 32 configured headers')
    seen = set()
    for value in values:
        if not isinstance(value, str) or len(value) > 4096 or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise Rejected('FFUF header contains invalid characters')
        name, colon, content = value.partition(':')
        if (not colon or not re.fullmatch(r'[A-Za-z][A-Za-z0-9-]{0,63}', name)
                or not content.strip() or KEYWORD in name):
            raise Rejected('FFUF headers need a literal name and a value')
        seen.add(name.lower())
    return values


def template(target, options):
    from .core import Rejected

    url = options.get('fuzz_url', target)
    body = options.get('request_body')
    values = headers(options)
    if not isinstance(url, str) or len(url) > 4096 or any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise Rejected('FFUF URL template must be a bounded HTTP(S) URL without whitespace')
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError as exc:
        raise Rejected('FFUF needs a fixed valid port; FUZZ is not supported in the port') from exc
    if (parts.scheme not in {'http', 'https'} or not parts.hostname or parts.username or parts.password
            or parts.fragment or port == 0 or KEYWORD in parts.scheme):
        raise Rejected('FFUF needs HTTP(S), a hostname and a fixed port; credentials/fragments are not URL fuzz positions')
    if body is not None and (not isinstance(body, str) or len(body) > 4096 or any(ord(c) < 32 for c in body)):
        raise Rejected('FFUF request body must be bounded text; wordlist bytes are inserted by FFUF')
    has_keyword = KEYWORD in url or body is not None and KEYWORD in body or any(KEYWORD in value for value in values)
    if not has_keyword:
        if parts.query:
            raise Rejected('Put uppercase FUZZ at the desired query, body, header or path position')
        url = url.rstrip('/') + '/FUZZ'
    method = options.get('verb', 'POST' if body is not None else 'GET')
    return url, body, values, method


def host_header(values):
    return next((value.partition(':')[2].strip() for value in values if value.partition(':')[0].lower() == 'host'), None)


def scoped(target, options, scope):
    from .core import Rejected

    url, body, values, method = template(target, options)
    probe = url.replace(KEYWORD, 'warden-fuzz-probe')
    if not scope.allows(probe):
        raise Rejected('FFUF URL template is outside scope; hostname fuzzing requires the corresponding wildcard scope')
    host = host_header(values)
    if host:
        if options.get('rotation'):
            raise Rejected('The rotation provider cannot preserve a custom Host header; choose a normal proxy route')
        virtual = urlsplit(url).scheme + '://' + host.replace(KEYWORD, 'warden-fuzz-probe') + '/'
        if not valid_virtual_host(host.replace(KEYWORD, 'warden-fuzz-probe'), urlsplit(url).scheme, scope):
            raise Rejected('FFUF Host header template is outside scope or malformed')
        if not scope.allows(virtual):
            raise Rejected('FFUF virtual hosts require their own authorized scope')
        if options.get('profile', 'unauth') != 'unauth':
            raise Rejected('Origin-bound auth profiles cannot be combined with a custom Host header')
    if options.get('recursion') and (not url.endswith('/FUZZ') or body and KEYWORD in body or host):
        raise Rejected('FFUF recursion requires a path template ending in /FUZZ, without body/Host fuzzing')
    return url, body, values, method


def valid_virtual_host(authority, scheme, scope):
    if not authority or any(char in authority for char in '/\\?#@') or any(ord(c) < 33 for c in authority):
        return False
    try:
        parts = urlsplit(scheme + '://' + authority)
        return bool(parts.hostname and parts.port != 0 and scope.allows(parts.geturl() + '/'))
    except ValueError:
        return False


def input_value(record):
    value = record.get('input', {}).get(KEYWORD) if isinstance(record.get('input'), dict) else None
    if isinstance(value, list) and all(type(item) is int and 0 <= item < 256 for item in value):
        return bytes(value).decode('utf-8', 'replace')
    if isinstance(value, str):
        try:
            return base64.b64decode(value, validate=True).decode('utf-8', 'replace')
        except ValueError:
            return value
    return None


def candidate_allowed(job, record, url, scope):
    if getattr(job, 'native_mode', False) and not scope.enforce:
        return True
    custom = host_header(headers(job.options))
    if custom:
        value = input_value(record)
        if KEYWORD in custom and value is None:
            return False
        if not valid_virtual_host(custom.replace(KEYWORD, value or ''), urlsplit(url).scheme, scope):
            return False
    return True


WILDCARD_REPEAT_LIMIT = 25


def response_fingerprint(record):
    """Return the status/size fingerprint shared by wildcard responses."""
    values = []
    for field in ("status", "length", "words", "lines"):
        value = record.get(field)
        if type(value) is not int or value < 0:
            return None
        values.append(value)
    return tuple(values)


def candidate_fingerprint(candidate, job=None):
    """Return ``(job, metrics)`` for a non-finding FFUF candidate, or None."""
    if candidate.get("tool") != "ffuf" or candidate.get("kind") == "finding_candidate":
        return None
    evidence = candidate.get("evidence")
    record = evidence.get("record") if isinstance(evidence, dict) else None
    if not isinstance(record, dict):
        return None
    fingerprint = response_fingerprint(record)
    if fingerprint is None:
        return None
    return (job or candidate.get("job"), fingerprint)


def defer_wildcard(job, record, line):
    """Buffer one FFUF result until the job ends.

    Returns ``(handled, dropped_lines)``. When a fingerprint repeats more than
    ``WILDCARD_REPEAT_LIMIT`` times, every buffered and later copy is dropped,
    because a WAF block page or catch-all route is not a discovered path.
    Other buffered results are returned by ``flush_deferred_wildcards``.
    """
    fingerprint = response_fingerprint(record)
    if fingerprint is None:
        return False, ()
    state = job.parser_state.setdefault('ffuf_response_fingerprints', {})
    if not state:
        state.update({'pending': [], 'counts': {}, 'wildcards': set()})
    counts = state['counts']
    counts[fingerprint] = counts.get(fingerprint, 0) + 1
    if fingerprint in state['wildcards']:
        return True, (line,)
    if counts[fingerprint] > WILDCARD_REPEAT_LIMIT:
        state['wildcards'].add(fingerprint)
        dropped = [pending for tag, pending in state['pending'] if tag == fingerprint]
        state['pending'] = [(tag, pending) for tag, pending in state['pending']
                            if tag != fingerprint]
        dropped.append(line)
        return True, tuple(dropped)
    state['pending'].append((fingerprint, line))
    return True, ()


def flush_deferred_wildcards(job):
    """Return buffered FFUF results whose fingerprints stayed below the limit."""
    state = job.parser_state.pop('ffuf_response_fingerprints', None)
    if not isinstance(state, dict):
        return []
    return [line for _fingerprint, line in state.get('pending') or ()]


def _url_reflects(url: str, word: str) -> bool:
    """True when ``word`` fills a host, path or query part of ``url``."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    host = (parts.hostname or '').casefold()
    if host == word.casefold() or host.startswith(word.casefold() + '.'):
        return True
    segments = [part for part in unquote(parts.path).split('/') if part]
    wanted = [part for part in unquote(word).strip('/').split('/') if part]
    if wanted and any(segments[index:index + len(wanted)] == wanted
                      for index in range(len(segments) - len(wanted) + 1)):
        return True
    query = unquote(parts.query)
    if query == word or query.startswith(word + '&') or query.endswith('&' + word):
        return True
    for pair in query.split('&'):
        key, _equals, value = pair.partition('=')
        if word in (key, value):
            return True
    return False


def input_identity(record, url="", *, url_fuzzed=True):
    """Return a request-input hash only when FUZZ is not reflected in the URL.

    Path, query and host fuzzing already names the discovered URL, so it keeps
    the same shared key as other tools. Body and header fuzzing can produce
    distinct requests on one URL and keeps the input hash in its key.
    """
    value = record.get('input')
    if not isinstance(value, dict):
        return ''
    word = input_value(record)
    if url and url_fuzzed and word and _url_reflects(url, word):
        return ''
    value = {key: content for key, content in value.items() if key != 'FFUFHASH'}
    return (hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True).encode()).hexdigest()
            if value else '')
