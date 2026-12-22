"""Scope-gated JavaScript analysis for Warden.

The bridge runs behind the ``js-analyze`` adapter.  It fetches a page or a
JavaScript file through the job's HTTP meter, follows the page's scripts,
source maps and lazy chunk references, stores the analysed artifacts under
Warden's data root, beautifies minified code and emits ordinary Warden JSONL
records (ENDPOINT, FINDING, TECHNOLOGY).

No secret value is ever written to stdout or the JSON report.  Raw fetched
bytes are stored privately for manual review; findings carry only a digest and
location.  A high-entropy match is reported as its own class so it stays
distinct from known signature matches.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import zlib
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

def _session_headers() -> dict[str, str]:
    """Optional operator-provided auth headers for logged-in JS capture.

    Values come only from the daemon environment, are never accepted as job
    options or written to reports, and are still subject to scope and meter
    routing. Control characters are rejected so a header cannot be split.
    """
    headers: dict[str, str] = {}
    for env_name, header_name in (("WARDEN_JS_COOKIE", "Cookie"),
                                  ("WARDEN_JS_AUTHORIZATION", "Authorization")):
        value = os.environ.get(env_name, "").strip()
        if (value and len(value) <= 8192
                and not any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
            headers[header_name] = value
    return headers


USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
BUILTIN_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
              "application/javascript,text/javascript,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Cache-Control": "no-cache",
    "Pragma": "no-cache",
}
JS_SUFFIXES = (".js", ".mjs", ".cjs")
STATIC_ASSET_SUFFIXES = (
    ".js", ".mjs", ".cjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".webp", ".ico", ".avif", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".webm", ".mp3", ".wav", ".ogg", ".map", ".pdf", ".zip", ".gz",
)
PLACEHOLDER_VALUES = {
    "example", "examples", "changeme", "change-me", "dummy", "sample",
    "placeholder", "null", "undefined", "true", "false", "your-api-key",
    "your_api_key", "your-token", "your_token", "xxxxxxxx", "test",
}


# ---------------------------------------------------------------------------
# Secret signatures (known-regex class)


@dataclass(frozen=True)
class SecretRule:
    name: str
    pattern: re.Pattern
    group: int
    severity: str


def _compile(name: str, expression: str, group: int = 0, severity: str = "high") -> SecretRule:
    return SecretRule(name, re.compile(expression), group, severity)


SECRET_RULES = (
    _compile("private_key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
    _compile("aws_access_key_id", r"\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[0-9A-Z]{16}\b"),
    _compile("github_pat", r"\bgithub_pat_[A-Za-z0-9_]{20,255}\b"),
    _compile("github_token", r"\bgh[pousr]_[A-Za-z0-9]{30,255}\b"),
    _compile("gitlab_pat", r"\bglpat-[A-Za-z0-9_-]{20,255}\b"),
    _compile("slack_token", r"\bxox[baprs]-[A-Za-z0-9-]{10,255}\b"),
    _compile("stripe_secret_key", r"\bsk_(?:live|test)_[A-Za-z0-9]{16,255}\b"),
    _compile("stripe_restricted_key", r"\brk_(?:live|test)_[A-Za-z0-9]{16,255}\b"),
    _compile("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b", severity="medium"),
    _compile("sendgrid_api_key", r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
    _compile("npm_token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    _compile("openai_api_key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,255}\b", severity="high"),
    _compile("anthropic_api_key", r"\bsk-ant-[A-Za-z0-9_-]{20,255}\b", severity="high"),
    _compile("twilio_api_key", r"\bSK[0-9a-fA-F]{32}\b", severity="medium"),
    _compile("discord_webhook", r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"),
    _compile("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
             severity="info"),
    _compile("generic_secret_assignment",
             r"(?i)\b(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|"
             r"auth[_-]?token|password|passwd|pwd)\b\s*[:=]\s*['\"]([^'\"\s]{8,128})['\"]",
             group=1, severity="medium"),
    _compile("bearer_token", r"(?i)\bBearer\s+([A-Za-z0-9._~+/-]{20,255})", group=1,
             severity="medium"),
)


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if len(lowered) < 6:
        return True
    if lowered in PLACEHOLDER_VALUES:
        return True
    if any(marker in lowered for marker in ("your-", "your_", "example.", "replace", "changeme",
                                             "process.env", "<", ">", "xxxx", "${")):
        return True
    return len(set(lowered)) <= 2


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _high_entropy_ok(value: str) -> bool:
    if not 24 <= len(value) <= 128:
        return False
    if re.fullmatch(r"[0-9a-fA-F]+", value):
        return False
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", value):
        return False
    if not (re.search(r"[a-z]", value) and re.search(r"[A-Z]", value) and re.search(r"\d", value)):
        return False
    if _entropy(value) < 4.5:
        return False
    # Long words and path-like strings are common in bundles; real tokens
    # rarely mix these punctuation ratios.
    if value.count("/") > len(value) // 4 or value.count("-") > len(value) // 2:
        return False
    return True


def _mask_known_secrets(text: str) -> str:
    """Remove secret values from snippets/comments stored in the report."""
    result = text
    for rule in SECRET_RULES:
        def replace(match: re.Match, source=result, rule=rule) -> str:
            if rule.group and match.lastindex and match.lastindex >= rule.group:
                start, end = match.span(rule.group)
                return source[match.start():start] + "[redacted]" + source[end:match.end()]
            return "[redacted]"
        result = rule.pattern.sub(replace, result)
    return result


def _redact_text(text: str) -> str:
    result = _mask_known_secrets(text)
    pattern = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/=_-]{24,128})(?![A-Za-z0-9+/=_-])")
    matches = [match for match in pattern.finditer(result) if _high_entropy_ok(match.group(1))]
    for match in reversed(matches):
        result = result[:match.start(1)] + "[redacted-high-entropy]" + result[match.end(1):]
    return result


# ---------------------------------------------------------------------------
# Analysis patterns

SINK_PATTERNS = (
    ("eval", re.compile(r"\beval\s*\("), "medium", "code"),
    ("function_constructor", re.compile(r"\b(?:new\s+)?Function\s*\("), "medium", "code"),
    ("document_write", re.compile(r"\bdocument\.write(?:ln)?\s*\("), "medium", "code"),
    ("inner_html", re.compile(r"\.innerHTML\s*\+?="), "medium", "code"),
    ("outer_html", re.compile(r"\.outerHTML\s*\+?="), "medium", "code"),
    ("insert_adjacent_html", re.compile(r"\.insertAdjacentHTML\s*\("), "medium", "code"),
    ("dangerously_set_inner_html", re.compile(r"\bdangerouslySetInnerHTML\b"), "medium", "code"),
    ("angular_bypass_security", re.compile(r"\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)?\s*\("),
     "medium", "code"),
    ("location_assign", re.compile(r"(?:\b(?:window|document)\.)?\blocation(?:\.href)?\s*(?:=(?!=)|\.(?:assign|replace)\s*\()"),
     "medium", "code"),
    ("window_open", re.compile(r"\bwindow\.open\s*\("), "low", "code"),
    ("post_message_send", re.compile(r"\.postMessage\s*\("), "low", "code"),
    ("post_message_listener", re.compile(r"addEventListener\s*\(\s*['\"]message['\"]"), "medium", "raw"),
    ("dom_parser", re.compile(r"\bnew\s+DOMParser\s*\(|\.parseFromString\s*\("), "low", "code"),
    ("timer_string", re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*['\"`]"), "medium", "raw"),
    ("prototype_pollution", re.compile(r"__proto__\s*(?:\[|=)|\.prototype\s*\[[^\]]+\]\s*="), "medium", "code"),
    ("prototype_merge", re.compile(r"\b_\.merge\s*\("), "low", "code"),
    ("child_process", re.compile(r"(?:require\s*\(\s*['\"]child_process['\"]\s*\)|"
                                 r"from\s*['\"]child_process['\"])"), "medium", "raw"),
)
GADGET_SOURCE_PATTERNS = (
    ("location_hash", re.compile(r"\blocation\.hash\b")),
    ("location_search", re.compile(r"\blocation\.search\b")),
    ("document_url", re.compile(r"\bdocument\.(?:URL|documentURI)\b")),
    ("document_referrer", re.compile(r"\bdocument\.referrer\b")),
    ("window_name", re.compile(r"\bwindow\.name\b")),
    ("url_search_params", re.compile(r"\bURLSearchParams\b")),
    ("local_storage", re.compile(r"\blocalStorage\b")),
    ("session_storage", re.compile(r"\bsessionStorage\b")),
    ("document_cookie", re.compile(r"\bdocument\.cookie\b")),
    ("post_message", re.compile(r"\.postMessage\s*\(|addEventListener\s*\(\s*['\"]message['\"]")),
)

FRAMEWORK_PATTERNS = {
    "Next.js": (r"__NEXT_DATA__", r"/_next/static/", r"__next_f", r"next/dist", r"next/router"),
    "React": (r"__REACT_DEVTOOLS_GLOBAL_HOOK__", r"react-dom", r"\bReactDOM\b",
              r"createRoot\s*\(", r"jsx-runtime", r"data-reactroot"),
    "Vue": (r"__VUE__", r"\bcreateApp\s*\(", r"vue-router", r"data-v-[0-9a-f]{6,}"),
    "Nuxt": (r"__NUXT__", r"/_nuxt/"),
    "Angular": (r"ng-version", r"@angular/", r"ng-reflect-", r"\bngOnInit\b"),
    "AngularJS": (r"angular\.module\s*\(", r"ng-app", r"angular\.version"),
    "Svelte": (r"__sveltekit", r"svelte/internal", r"data-svelte-h"),
    "Vite": (r"__vite__mapDeps", r"vite/preload-helper", r"/@vite/client"),
    "Webpack": (r"__webpack_require__", r"webpackJsonp", r"webpackChunk"),
    "Remix": (r"__remixContext", r"remix-run"),
    "Astro": (r"astro-island", r"data-astro-"),
    "Ember.js": (r"\bEmber\.", r"ember-cli"),
    "Alpine.js": (r"\bAlpine\.data\b", r"x-data=", r"x-on:"),
    "jQuery": (r"\bjQuery\.fn\.jquery\b", r"\bjquery(?:-|\.min)?\.js\b"),
    "Bootstrap": (r"\bBootstrap\b", r"bootstrap(?:\.bundle)?\.min\.js"),
}

LIBRARY_PATTERNS = (
    ("jQuery", (
        r"\bjQuery\.fn\.jquery\s*=\s*['\"]([0-9][0-9A-Za-z.+-]*)['\"]",
        r"\b(?:jQuery|jquery)\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[A-Za-z0-9.]+)?)\b",
        r"\bjquery[/@-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b",
    )),
    ("Bootstrap", (
        r"\bBootstrap\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b",
        r"\bbootstrap[/@-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b",
    )),
    ("lodash", (
        r"\blodash[/@ -]?v?([0-9]+\.[0-9]+\.[0-9]+)\b",
        r"\bLODASH_VERSION\s*=\s*['\"]([0-9][^'\"]*)['\"]",
    )),
    ("Handlebars", (
        r"\bHandlebars\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b",
        r"\bHandlebars\.VERSION\s*=\s*['\"]([0-9][^'\"]*)['\"]",
    )),
    ("React", (
        r"\bReact\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b",
        r"\bReact\.version\s*=\s*['\"]([0-9][^'\"]*)['\"]",
        r"\breact(?:-dom)?@([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
    )),
    ("Vue", (
        r"\bVue\.js\s+v([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b",
        r"\bVue\.version\s*=\s*['\"]([0-9][^'\"]*)['\"]",
        r"\bvue@([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
    )),
    ("Angular", (
        r"\bAngular\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b",
        r"\bng-version=[\"']([0-9][^\"']*)[\"']",
    )),
    ("AngularJS", (
        r"\bAngularJS\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b",
        r"angular\.version\s*=\s*\{[^}]*full:\s*['\"]([0-9][^'\"]*)['\"]",
    )),
    ("Underscore.js", (
        r"\bUnderscore(?:\.js)?\s+v?([0-9]+\.[0-9]+\.[0-9]+)\b",
        r"\b_\.VERSION\s*=\s*['\"]([0-9][^'\"]*)['\"]",
    )),
    ("moment.js", (
        r"\bmoment(?:\.js)?\s+v?([0-9]+\.[0-9]+\.[0-9]+)\b",
        r"\bmoment\.version\s*=\s*['\"]([0-9][^'\"]*)['\"]",
    )),
    ("axios", (
        r"\baxios\s+v([0-9]+\.[0-9]+\.[0-9]+)\b",
        r"\baxios@([0-9]+\.[0-9]+\.[0-9]+)",
    )),
)

# Offline advisory rules.  These are deliberately conservative, known-fixed
# baselines, not a live CVE lookup service.
ADVISORY_RULES = (
    ("jquery", "<", "3.5.0", "CVE-2020-11022/11023", "medium",
     "jQuery htmlPrefilter XSS fixed in 3.5.0"),
    ("bootstrap", "3.x<", "3.4.1", "CVE-2018-14040/14041/14042", "medium",
     "Bootstrap 3 XSS fixed in 3.4.1"),
    ("bootstrap", "4.x<", "4.3.1", "CVE-2018-14042/2019-8331", "medium",
     "Bootstrap 4 XSS fixed in 4.3.1"),
    ("lodash", "<", "4.17.21", "CVE-2021-23337", "high",
     "lodash template command injection fixed in 4.17.21"),
    ("handlebars", "<", "4.7.7", "CVE-2021-23369", "high",
     "Handlebars prototype pollution/RCE fixed in 4.7.7"),
    ("axios", "<", "0.21.1", "CVE-2020-28168", "medium",
     "axios SSRF fixed in 0.21.1"),
    ("angularjs", "eol", "", "EOL", "info", "AngularJS 1.x is end-of-life"),
    ("vue", "major=2", "", "EOL", "info", "Vue 2 is end-of-life"),
    ("moment.js", "maintenance", "", "MAINTENANCE", "info",
     "moment.js is in maintenance mode"),
)
OUTDATED_BASELINES = {
    "jquery": "3.7.1",
    "bootstrap": "4.3.1",
    "lodash": "4.17.21",
    "handlebars": "4.7.7",
    "axios": "0.21.1",
}
CATEGORY_WORDS = (
    ("auth", ("auth", "login", "logout", "signin", "signup", "oauth", "sso", "session",
              "password", "mfa", "token", "verify")),
    ("admin", ("admin", "internal", "debug", "manage", "management", "console",
               "actuator", "staff", "root", "ops", "config")),
    ("billing", ("billing", "payment", "invoice", "subscription", "checkout", "plan",
                 "price", "coupon", "refund")),
    ("users", ("user", "users", "profile", "account", "member", "team", "invite")),
    ("workspace_repo", ("workspace", "project", "repo", "repository", "git", "branch",
                        "commit", "pull", "review", "organization", "org")),
    ("ai", ("chat", "ai", "assistant", "completion", "prompt", "model", "agent", "bot")),
    ("search", ("search", "query", "filter", "lookup", "autocomplete")),
    ("content", ("content", "file", "upload", "download", "asset", "image", "media")),
    ("integrations", ("integration", "webhook", "github", "gitlab", "slack", "jira",
                      "linear", "connect", "sso", "plugin", "app")),
    ("settings", ("setting", "settings", "preference", "feature", "flag", "toggle")),
    ("notifications", ("notification", "alert", "email", "message", "subscribe")),
)
ADMIN_WORDS = {"admin", "internal", "debug", "manage", "management", "console",
               "actuator", "staff", "root", "private", "ops", "config", "system"}
API_WORDS = {"api", "rest", "graphql", "gql", "rpc", "service"}
COMMENT_WORDS = re.compile(
    r"(?i)\b(todo|fixme|hack|bug|admin|debug|secret|key|token|password|deprecated|"
    r"internal|do not|xxx|vulnerab|unsafe|test|staging|legacy|backdoor|credential)\b"
)

HTML_SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
HTML_LINK = re.compile(r"<link\b([^>]*)>", re.IGNORECASE)
SOURCE_MAP = re.compile(
    r"(?://[#@]\s*sourceMappingURL=([^\s'\"<>]+)|/\*[#@]\s*sourceMappingURL=([^\s*]+)\s*\*/)"
)
SINK_CALL = (
    re.compile(r"\bfetch\s*\(\s*([^)\n;]{1,600})"),
    re.compile(r"\baxios(?:\s*\.\s*(?:get|post|put|delete|patch|head|options|request))?\s*\(\s*([^,\n;)]{1,600})"),
    re.compile(r"\b(?:jQuery|\$)\.(?:ajax|get|getJSON|post)\s*\(\s*([^,\n;)]{1,600})"),
    re.compile(r"\.open\s*\(\s*['\"][A-Z]+['\"]\s*,\s*([^,\n;)]{1,600})"),
    re.compile(r"\baxios\s*\(\s*\{[^}]{0,500}?url\s*:\s*([^,\n;}]{1,600})", re.DOTALL),
)
FEATURE_FLAG = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9_$])
    ["']?
    (
      (?:[A-Za-z_$][A-Za-z0-9_$.-]*)?(?:feature|flag|toggle|experiment|beta|rollout)[A-Za-z0-9_$.-]{0,64}
      |(?:enable|is|has)(?:Feature|Flag|Beta|Experiment|Toggle)[A-Za-z0-9]*
    )
    ["']?\s*[:=]\s*
    (true|false|null|["'][^"'\n]{0,80}["'])
    """
)
FEATURE_FLAG_NAME = re.compile(
    r"(?:^|[_.$-])(?:feature|flag|toggle|experiment|beta|rollout)(?:$|[_.$-])"
    r"|(?:^|[_.$-])(?:FEATURE|FLAG|TOGGLE|EXPERIMENT|BETA|ROLLOUT)(?:$|[_.$-])"
    r"|^(?:feature|flag|toggle|experiment|beta|rollout)(?:[A-Z0-9]|$)"
    r"|^(?:[A-Za-z_$][A-Za-z0-9_$.-]*[_.-])?"
    r"(?:FEATURE|FLAG|TOGGLE|EXPERIMENT|BETA|ROLLOUT)(?:[_.$-]|$)"
    r"|(?<=[a-z])(?:Feature|Flag|Toggle|Experiment|Beta|Rollout)(?:[A-Z0-9]|$)"
    r"|(?:enable|is|has)(?:Feature|Flag|Beta|Experiment|Toggle)[A-Za-z0-9]*"
)


def _feature_flag_name_ok(name: str) -> bool:
    return bool(FEATURE_FLAG_NAME.search(name))


ENV_FLAG = re.compile(
    r"\bprocess\.env\.(NEXT_PUBLIC_[A-Z0-9_]*(?:FLAG|FEATURE|BETA|ADMIN|DEBUG)[A-Z0-9_]*)\b"
)


# ---------------------------------------------------------------------------
# Lexer, helpers and pure analysis


@dataclass
class Token:
    kind: str          # string, template, comment_line, comment_block
    value: str
    start: int
    end: int


def _decode_js_escapes(value: str) -> str:
    out = []
    index = 0
    length = len(value)
    escapes = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f",
               "v": "\v", "0": "\0", "\\": "\\", "'": "'", '"': '"', "`": "`"}
    while index < length:
        char = value[index]
        if char != "\\" or index + 1 >= length:
            out.append(char)
            index += 1
            continue
        following = value[index + 1]
        if following in escapes:
            out.append(escapes[following])
            index += 2
        elif following == "x" and re.match(r"[0-9a-fA-F]{2}", value[index + 2:index + 4]):
            out.append(chr(int(value[index + 2:index + 4], 16)))
            index += 4
        elif following == "u" and re.match(r"[0-9a-fA-F]{4}", value[index + 2:index + 6]):
            out.append(chr(int(value[index + 2:index + 6], 16)))
            index += 6
        elif following == "\n":
            index += 2
        else:
            out.append(following)
            index += 2
    return "".join(out)


def scan_js(text: str) -> list[Token]:
    """Extract string/template literals and comments without executing JS."""
    tokens: list[Token] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "/" and index + 1 < length:
            following = text[index + 1]
            if following == "/":
                end = text.find("\n", index + 2)
                end = length if end < 0 else end
                tokens.append(Token("comment_line", text[index:end], index, end))
                index = end
                continue
            if following == "*":
                end = text.find("*/", index + 2)
                end = length if end < 0 else end + 2
                tokens.append(Token("comment_block", text[index:end], index, end))
                index = end
                continue
        if char in ("'", '"'):
            quote = char
            cursor = index + 1
            escaped = False
            while cursor < length:
                current = text[cursor]
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == quote:
                    break
                elif current == "\n":
                    break
                cursor += 1
            if cursor < length and text[cursor] == quote:
                raw = text[index + 1:cursor]
                tokens.append(Token("string", _decode_js_escapes(raw), index, cursor + 1))
                index = cursor + 1
                continue
            index += 1
            continue
        if char == "`":
            cursor = index + 1
            escaped = False
            while cursor < length:
                current = text[cursor]
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == "`":
                    break
                cursor += 1
            if cursor < length and text[cursor] == "`":
                raw = text[index + 1:cursor]
                tokens.append(Token("template", _decode_js_escapes(raw), index, cursor + 1))
                index = cursor + 1
                continue
            index += 1
            continue
        index += 1
    return tokens


def mask_tokens(text: str, tokens: list[Token], kinds: set[str]) -> str:
    chars = list(text)
    for token in tokens:
        if token.kind not in kinds:
            continue
        for position in range(token.start, min(token.end, len(chars))):
            if chars[position] != "\n":
                chars[position] = " "
    return "".join(chars)


class LineIndex:
    def __init__(self, text: str):
        self.starts = [0]
        for match in re.finditer("\n", text):
            self.starts.append(match.end())

    def line(self, position: int) -> int:
        low, high = 0, len(self.starts) - 1
        while low < high:
            middle = (low + high + 1) // 2
            if self.starts[middle] <= position:
                low = middle
            else:
                high = middle - 1
        return low + 1


def _sanitize_path(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-")[:120] or "asset"


def _looks_like_js_url(url: str) -> bool:
    try:
        return urlsplit(url).path.lower().endswith(JS_SUFFIXES)
    except ValueError:
        return False


def _looks_like_html(text: str, content_type: str = "") -> bool:
    ctype = (content_type or "").lower()
    if "html" in ctype:
        return True
    if any(marker in ctype for marker in ("javascript", "ecmascript", "json")):
        return False
    head = text[:2048].lstrip().lower()
    return (head.startswith(("<!doctype html", "<html")) or "<html" in head
            or ("<head" in head and "<script" in head))


def _looks_like_static_asset(path: str) -> bool:
    lowered = path.lower()
    return any(lowered.endswith(suffix) for suffix in STATIC_ASSET_SUFFIXES)


def _normalize_template(value: str) -> str:
    return re.sub(r"\$\{[^{}]*\}", "{param}", value)


def _first_call_argument(expression: str) -> str:
    """Return the first argument of a call, stopping at a top-level comma."""
    quote = ""
    escaped = False
    depth = 0
    for index, character in enumerate(expression):
        if quote:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = ""
            continue
        if character in "'\"`":
            quote = character
        elif character in "([{":
            depth += 1
        elif character in ")]}":
            if depth == 0:
                return expression[:index]
            depth -= 1
        elif character == "," and depth == 0:
            return expression[:index]
    return expression


def _expression_template(expression: str) -> str | None:
    """Turn a simple string/concatenation JS expression into a path template."""
    expression = _first_call_argument(expression).strip()
    if not expression or len(expression) > 1200:
        return None
    tokens = [token for token in scan_js(expression) if token.kind in {"string", "template"}]
    if not tokens or len(tokens) > 20:
        return None
    pieces: list[str] = []
    previous_end = 0
    for index, token in enumerate(tokens):
        gap = expression[previous_end:token.start]
        if index > 0:
            remainder = re.sub(r"[\s,()\[\]{};]", "", gap)
            if remainder not in {"", "+"}:
                pieces.append("{param}")
        value = (_normalize_template(token.value) if token.kind == "template" else token.value)
        pieces.append(value)
        previous_end = token.end
    trailing = re.sub(r"[\s,()\[\]{};]", "", expression[previous_end:])
    if trailing and trailing != "+" and any(char.isalpha() or char in "._" for char in trailing):
        pieces.append("{param}")
    result = "".join(pieces).strip()
    return result or None


def _looks_like_path(value: str) -> bool:
    if not value or len(value) > 2048 or value.startswith("//"):
        return False
    if any(character.isspace() or ord(character) < 32 for character in value):
        return False
    if value.startswith(("/*", "#", "?")):
        return False
    if re.search(r"(?:\\[dwsb]|\(\?|\^|\$)", value):
        return False
    path = value.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/") or len(path) < 2:
        return False
    if _looks_like_static_asset(path):
        return False
    if re.fullmatch(r"/[A-Za-z0-9_-]", path):
        return False
    return bool(re.search(r"[A-Za-z0-9]", path))


def _resolve_http(base_url: str, value: str) -> str | None:
    value = value.strip()
    if not value:
        return None
    try:
        resolved = urljoin(base_url, value)
        parts = urlsplit(resolved)
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return None
    if parts.username or parts.password or parts.port == 0:
        return None
    clean = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
    return clean if len(clean) <= 131072 else None


def _line_snippet(text: str, position: int, limit: int = 200) -> str:
    start = max(0, position - limit // 2)
    end = min(len(text), position + limit // 2)
    snippet = text[start:end].replace("\r", " ").replace("\n", " ").strip()
    return _redact_text(re.sub(r"\s+", " ", snippet))[:limit]


def _enclosing_function(text: str, position: int) -> str:
    prefix = text[max(0, position - 4000):position]
    pattern = re.compile(
        r"(?:function\s+([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s*)?"
        r"(?:function\b|\([^)]*\)\s*(?:=>|\{))|(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^()]{0,200}\)\s*\{)"
    )
    last = ""
    for match in pattern.finditer(prefix):
        value = next((group for group in match.groups() if group), "")
        if value and not re.fullmatch(r"(?:if|for|while|switch|catch|function|return)", value):
            last = value
    return last[:100]


def _version_tuple(value: str) -> tuple[int, ...] | None:
    match = re.match(r"\s*[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?", value or "")
    if not match:
        return None
    return tuple(int(part) for part in match.groups(default="0") if part is not None)


def _compare(left: str, right: str) -> int:
    a, b = _version_tuple(left), _version_tuple(right)
    if a is None or b is None:
        return 0
    a = (a + (0, 0, 0))[:3]
    b = (b + (0, 0, 0))[:3]
    return (a > b) - (a < b)


def _advisories(name: str, version: str) -> list[dict]:
    key = name.casefold()
    major = (_version_tuple(version) or (0, 0, 0))[0]
    found = []
    for rule_name, condition, fixed, advisory, severity, title in ADVISORY_RULES:
        if rule_name != key:
            continue
        matched = False
        if condition == "<" and fixed and _compare(version, fixed) < 0:
            matched = True
        elif condition == "3.x<" and major == 3 and _compare(version, fixed) < 0:
            matched = True
        elif condition == "4.x<" and major == 4 and _compare(version, fixed) < 0:
            matched = True
        elif condition == "eol":
            matched = True
        elif condition == "major=2":
            matched = major == 2
        elif condition == "maintenance":
            matched = True
        if matched:
            found.append({"id": advisory, "severity": severity, "title": title,
                          "fixed": fixed, "condition": condition})
    return found


def _library_status(name: str, version: str) -> tuple[bool, str, list[dict]]:
    key = name.casefold()
    advisories = _advisories(key, version)
    baseline = OUTDATED_BASELINES.get(key)
    outdated = bool(baseline and _compare(version, baseline) < 0)
    if advisories:
        status = "known_fixed_baseline" if any(a["condition"] == "<" or a["condition"].endswith("<")
                                                for a in advisories) else advisories[0]["id"].lower()
    elif outdated:
        status = "outdated"
    else:
        status = "detected"
    return outdated, status, advisories


def _api_path_parts(path: str) -> list[str]:
    return [part for part in path.split("/") if part]


def _version_in_path(path: str) -> str | None:
    match = re.search(r"(?:^|/)(v\d+(?:beta\d*)?)(?:/|$)", path, re.IGNORECASE)
    return match.group(1).lower() if match else None


def _api_group(path: str) -> str:
    parts = _api_path_parts(path)
    while parts and (parts[0].casefold() in API_WORDS or re.fullmatch(r"v\d+(?:beta\d*)?", parts[0],
                                                                        re.IGNORECASE)):
        parts.pop(0)
    if not parts:
        return "root"
    group = parts[0].strip("{}()[] ").lower()
    return re.sub(r"[^a-z0-9_.-]", "", group)[:40] or "root"


def _feature_category(path: str) -> str:
    words = [part.lower() for part in _api_path_parts(path)]
    for category, keys in CATEGORY_WORDS:
        if any(word in keys for word in words):
            return category
    return "other"


def analyze_javascript(text: str, source_url: str, scope=None) -> dict:
    """Analyse one JavaScript text without executing it.

    ``scope`` is an optional predicate over resolved http(s) URLs.  Endpoints
    outside the predicate stay in the report's skipped list but are never
    emitted as candidates.
    """
    scope = scope or (lambda _url: True)
    tokens = scan_js(text)
    lines = LineIndex(text)
    comments = [token for token in tokens if token.kind.startswith("comment")]
    strings = [token for token in tokens if token.kind in {"string", "template"}]
    comment_mask = mask_tokens(text, tokens, {"comment_line", "comment_block"})
    code_mask = mask_tokens(text, tokens, {"string", "template", "comment_line", "comment_block"})

    endpoints: dict[str, dict] = {}
    skipped: list[dict] = []

    def add_endpoint(raw: str, line: int, context: str, method: str = "") -> None:
        value = _normalize_template(raw).strip()
        resolved = _resolve_http(source_url, value)
        if not resolved:
            return
        if not scope(resolved):
            if len(skipped) < 500:
                skipped.append({"url": resolved, "reason": "outside scope"})
            return
        entry = endpoints.setdefault(resolved, {"url": resolved, "line": line,
                                                "contexts": set(), "methods": set()})
        entry["contexts"].add(context)
        if method:
            entry["methods"].add(method.upper())
        entry["line"] = min(entry["line"], line)

    # Literal URLs and root-relative paths.
    for token in strings:
        if len(token.value) > 2048:
            continue
        value = token.value.strip()
        if token.kind == "template":
            value = _normalize_template(value)
        if value.startswith(("http://", "https://", "//")):
            if not any(character.isspace() or ord(character) < 32 for character in value):
                add_endpoint(value, lines.line(token.start), "literal")
        elif _looks_like_path(value):
            add_endpoint(value, lines.line(token.start), "literal")

    # fetch/axios/XHR call arguments, including concatenated relative paths.
    for pattern in SINK_CALL:
        for match in pattern.finditer(comment_mask):
            expression = match.group(1)
            value = _expression_template(expression)
            if not value:
                continue
            if not (value.startswith(("http://", "https://", "//", "/", "./", "../"))
                    or re.match(r"^[A-Za-z0-9_.-]+(?:/|$)", value)):
                continue
            if not _looks_like_path("/" + value) and not value.startswith(("http", "//")):
                # Relative API paths are still useful when the call is fetch/axios.
                if "/" not in value and not value.startswith("?"):
                    continue
            method = ""
            tail = text[match.end():match.end() + 220]
            method_match = re.search(r"method\s*:\s*['\"]([A-Z]+)['\"]", tail, re.IGNORECASE)
            if method_match:
                method = method_match.group(1).upper()
            add_endpoint(value, lines.line(match.start()), "api_call", method)

    # Deduplicate secret-like values per file and classify known vs entropy.
    known_digests: set[str] = set()
    secrets: list[dict] = []
    for rule in SECRET_RULES:
        for match in rule.pattern.finditer(text):
            try:
                value = match.group(rule.group) if rule.group else match.group(0)
                position = match.start(rule.group) if rule.group else match.start()
            except IndexError:
                continue
            if not value or _is_placeholder(value):
                continue
            if rule.name == "generic_secret_assignment" and _entropy(value) < 2.6:
                continue
            digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()
            if digest in known_digests:
                continue
            known_digests.add(digest)
            secrets.append({
                "secret_class": "known_regex", "kind": rule.name,
                "severity": rule.severity, "source_url": source_url,
                "original_source": "", "line": lines.line(position),
                "sha256": digest, "length": len(value),
            })

    high_entropy: list[dict] = []
    seen_entropy: set[str] = set()
    for token in strings:
        if token.kind != "string":
            continue
        for match in re.finditer(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/=_-]{24,128})(?![A-Za-z0-9+/=_-])",
                                 token.value):
            value = match.group(1)
            if not _high_entropy_ok(value):
                continue
            digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()
            if digest in known_digests or digest in seen_entropy:
                continue
            seen_entropy.add(digest)
            high_entropy.append({
                "secret_class": "high_entropy", "kind": "high_entropy_string",
                "severity": "unknown", "source_url": source_url,
                "original_source": "", "line": lines.line(token.start + match.start(1)),
                "sha256": digest, "length": len(value),
            })
    secrets.extend(high_entropy)

    # Interesting comments and feature flags.
    interesting_comments: list[dict] = []
    seen_comments: set[str] = set()
    for token in comments:
        if not COMMENT_WORDS.search(token.value):
            continue
        snippet = _redact_text(re.sub(r"\s+", " ", token.value).strip())[:240]
        key = f"{source_url}|{snippet}"
        if key in seen_comments:
            continue
        seen_comments.add(key)
        interesting_comments.append({"source_url": source_url,
                                     "line": lines.line(token.start), "text": snippet})

    feature_flags: list[dict] = []
    seen_flags: set[tuple[str, str]] = set()
    for match in FEATURE_FLAG.finditer(comment_mask):
        name = match.group(1).strip("'\"")
        value = _redact_text(match.group(2).strip("'\""))
        key = (name.casefold(), value.casefold())
        if not name or not _feature_flag_name_ok(name) or key in seen_flags:
            continue
        seen_flags.add(key)
        feature_flags.append({"name": name[:120], "value": value[:120],
                              "source_url": source_url, "line": lines.line(match.start())})
    for match in ENV_FLAG.finditer(comment_mask):
        name = match.group(1)
        key = (name.casefold(), "env")
        if key in seen_flags:
            continue
        seen_flags.add(key)
        feature_flags.append({"name": name[:120], "value": "process.env",
                              "source_url": source_url, "line": lines.line(match.start())})

    # Dangerous sinks and gadget source candidates.
    sinks: list[dict] = []
    seen_sinks: set[tuple[str, str, str]] = set()
    for kind, pattern, severity, surface in SINK_PATTERNS:
        haystack = code_mask if surface == "code" else comment_mask
        for match in pattern.finditer(haystack):
            function_name = _enclosing_function(text, match.start())
            snippet = _line_snippet(text, match.start())
            key = (kind, function_name, hashlib.sha256(snippet.encode()).hexdigest()[:12])
            if key in seen_sinks:
                continue
            seen_sinks.add(key)
            sinks.append({"kind": kind, "severity": severity, "source_url": source_url,
                          "line": lines.line(match.start()), "function": function_name,
                          "snippet": snippet})
    gadget_sources: list[dict] = []
    seen_sources: set[str] = set()
    for kind, pattern in GADGET_SOURCE_PATTERNS:
        for match in pattern.finditer(code_mask):
            if kind in seen_sources:
                break
            seen_sources.add(kind)
            gadget_sources.append({"kind": kind, "source_url": source_url,
                                   "line": lines.line(match.start())})

    # Library versions (banner comments and explicit version assignments).
    libraries: list[dict] = []
    seen_libraries: set[tuple[str, str]] = set()
    library_text = text
    for name, patterns in LIBRARY_PATTERNS:
        for pattern in patterns:
            match = re.search(pattern, library_text, re.IGNORECASE)
            if not match:
                continue
            version = match.group(1).strip()
            if not version or len(version) > 40:
                continue
            key = (name.casefold(), version)
            if key in seen_libraries:
                continue
            seen_libraries.add(key)
            outdated, status, advisories = _library_status(name, version)
            libraries.append({"name": name, "version": version, "source_url": source_url,
                              "line": lines.line(match.start()), "status": status,
                              "outdated": outdated, "advisories": advisories,
                              "evidence": _line_snippet(text, match.start(), 160)})
    for token in comments:
        if not (token.value.startswith("/*!") or re.search(r"(?i)@license|copyright", token.value)):
            continue
        match = re.match(r"/\*!?\s*([A-Za-z][A-Za-z0-9 ._-]{1,39}?)\s+v?(\d+\.\d+(?:\.\d+)?)"
                         r"(?:[-+][0-9A-Za-z.-]+)?", token.value)
        if not match:
            continue
        name = re.sub(r"\s+", " ", match.group(1)).strip(" -")
        if name.casefold() in {"license", "copyright", "the", "version"}:
            continue
        version = match.group(2)
        if any(existing["name"].casefold() == name.casefold() for existing in libraries):
            continue
        key = (name.casefold(), version)
        if key in seen_libraries:
            continue
        seen_libraries.add(key)
        outdated, status, advisories = _library_status(name, version)
        libraries.append({"name": name, "version": version, "source_url": source_url,
                          "line": lines.line(token.start), "status": status,
                          "outdated": outdated, "advisories": advisories,
                          "evidence": _redact_text(token.value[:160])})

    # Framework indicators.
    frameworks: list[dict] = []
    for name, patterns in FRAMEWORK_PATTERNS.items():
        evidence = []
        for pattern in patterns:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                evidence.append(_line_snippet(text, match.start(), 140))
                if len(evidence) >= 3:
                    break
        if evidence:
            frameworks.append({"name": name, "source_url": source_url, "evidence": evidence})

    # Drop literal directory prefixes when a more specific endpoint under the
    # same path was also found (for example '/api/users/' next to
    # '/api/users/{param}').  The origin root is never pruned.
    active_endpoints = {
        url: entry for url, entry in endpoints.items()
        if not (
            url.endswith("/")
            and (urlsplit(url).path or "/") != "/"
            and any(other != url and other.startswith(url) for other in endpoints)
        )
    }

    # Basic per-text API and feature classification.
    api_calls = []
    routes = []
    admin_routes = []
    params: dict[str, list[str]] = {}
    for url, entry in active_endpoints.items():
        parts = urlsplit(url)
        path = parts.path or "/"
        query_names = [name for name, _value in parse_qsl(parts.query, keep_blank_values=True)]
        for name in query_names:
            params.setdefault(name, [])
            if url not in params[name]:
                params[name].append(url)
        route = {"url": url, "path": path, "line": entry["line"],
                 "contexts": sorted(entry["contexts"]), "methods": sorted(entry["methods"])}
        routes.append(route)
        methods = sorted(entry["methods"]) if entry["methods"] else ["GET"]
        is_api = (any(part.casefold() in API_WORDS for part in _api_path_parts(path))
                  or bool(_version_in_path(path)) or "api_call" in entry["contexts"]
                  or (parts.hostname or "").lower().startswith("api."))
        if is_api:
            api_calls.append({"url": url, "path": path, "line": entry["line"],
                              "group": _api_group(path), "version": _version_in_path(path),
                              "methods": methods})
        segments = {part.casefold() for part in _api_path_parts(path)}
        if segments & ADMIN_WORDS:
            admin_routes.append({"url": url, "line": entry["line"]})

    return {
        "endpoints": [{"url": url, "line": entry["line"],
                       "contexts": sorted(entry["contexts"]),
                       "methods": sorted(entry["methods"])}
                      for url, entry in active_endpoints.items()],
        "routes": routes,
        "api_calls": api_calls,
        "admin_routes": admin_routes,
        "params": params,
        "feature_flags": feature_flags,
        "comments": interesting_comments,
        "sinks": sinks,
        "gadget_sources": gadget_sources,
        "libraries": libraries,
        "frameworks": frameworks,
        "secrets": secrets,
        "skipped": skipped,
    }


# ---------------------------------------------------------------------------
# HTML and source map helpers


def _attr_value(attributes: str, name: str) -> str:
    match = re.search(rf"\b{name}\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'=<>`]+))",
                      attributes, re.IGNORECASE)
    if not match:
        return ""
    return next((group for group in match.groups() if group is not None), "")


def html_scripts(html: str) -> tuple[list[str], list[dict]]:
    """Return external script URLs and inline JS blocks from one page."""
    external: list[str] = []
    inline: list[dict] = []
    cleaned = re.sub(r"<!--.*?-->", lambda m: " " * len(m.group(0)), html, flags=re.DOTALL)
    for match in HTML_SCRIPT.finditer(cleaned):
        attributes, body = match.group(1), match.group(2)
        source = _attr_value(attributes, "src").strip()
        if source:
            external.append(source)
            continue
        kind = _attr_value(attributes, "type").lower()
        if kind and not any(marker in kind for marker in ("javascript", "module", "ecmascript", "babel")):
            continue
        if body.strip():
            inline.append({"code": body, "start": match.start(2)})
    for match in HTML_LINK.finditer(cleaned):
        attributes = match.group(1)
        rel = _attr_value(attributes, "rel").lower()
        href = _attr_value(attributes, "href").strip()
        if not href:
            continue
        kind = _attr_value(attributes, "as").lower()
        if "modulepreload" in rel or ("preload" in rel and kind == "script"):
            external.append(href)
    return external, inline


def source_map_refs(text: str) -> list[str]:
    refs = []
    for match in SOURCE_MAP.finditer(text):
        value = (match.group(1) or match.group(2) or "").strip()
        if value and value not in refs:
            refs.append(value)
    return refs


def inline_data_map(value: str) -> dict | None:
    if not value.startswith("data:"):
        return None
    header, separator, payload = value.partition(",")
    if not separator:
        return None
    try:
        if ";base64" in header.lower():
            raw = base64.b64decode(payload)
        else:
            from urllib.parse import unquote_to_bytes
            raw = unquote_to_bytes(payload)
        parsed = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, OSError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _lazy_reference_urls(base_url: str, value: str) -> list[str]:
    """Resolve a chunk-looking string.  Relative chunk dirs often live at root."""
    value = value.strip()
    if not value or len(value) > 1024 or "{" in value or "${" in value:
        return []
    if any(character.isspace() or ord(character) < 32 for character in value):
        return []
    path = value.split("?", 1)[0].split("#", 1)[0]
    if not path.lower().endswith(JS_SUFFIXES):
        return []
    if value.startswith(("data:", "javascript:", "mailto:")):
        return []
    try:
        base = urlsplit(base_url)
    except ValueError:
        return []
    origin = f"{base.scheme}://{base.netloc}"
    candidates = []
    if value.startswith("//") or value.startswith(("http://", "https://")):
        resolved = _resolve_http(base_url, value)
        if resolved:
            candidates.append(resolved)
    elif value.startswith("/"):
        resolved = _resolve_http(origin + "/", value)
        if resolved:
            candidates.append(resolved)
    else:
        roots = (base_url,) if value.startswith(("./", "../")) else (base_url, origin + "/")
        for root in roots:
            resolved = _resolve_http(root, value)
            if resolved and resolved not in candidates:
                candidates.append(resolved)
    return candidates


def lazy_candidates(text: str, base_url: str) -> list[str]:
    """Find static script/chunk references in page text or a runtime bundle."""
    urls: list[str] = []
    seen: set[str] = set()
    tokens = scan_js(text)
    for token in tokens:
        if token.kind not in {"string", "template"}:
            continue
        value = token.value.strip()
        if len(value) > 1024 or not value.lower().split("?", 1)[0].endswith(JS_SUFFIXES):
            continue
        if token.kind == "template" and "${" in value:
            continue
        for candidate in _lazy_reference_urls(base_url, value):
            if candidate not in seen:
                seen.add(candidate)
                urls.append(candidate)
    # Webpack runtime chunk maps: publicPath + chunkId.hash(.chunk).js.
    if ("__webpack_require__" in text or "webpackJsonp" in text or ".chunk.js" in text
            or "static/chunks/" in text):
        public_paths = re.findall(
            r"(?:\.p\s*=\s*|publicPath\s*[:=]\s*)['\"]([^'\"]{1,160}/)['\"]", text)
        public_paths += re.findall(r"['\"]([^'\"]*(?:static/|chunks/)[^'\"]*/)['\"]", text)
        hash_maps = []
        for match in re.finditer(r"\{([^{}]{8,2000})\}", text):
            entries = re.findall(
                r"""(?:["']?([A-Za-z0-9_]+)["']?)\s*:\s*["']([a-fA-F0-9]{4,32})["']""",
                match.group(1))
            if len(entries) >= 2:
                hash_maps.append(entries)
        for path in dict.fromkeys(public_paths):
            if len(path) > 160 or "//" in path:
                continue
            for entries in hash_maps[:10]:
                for identifier, digest in entries[:200]:
                    if "static/chunks" in path or "_next" in path:
                        candidate = f"{path}{identifier}.{digest}.js"
                    elif "static/js" in path or path.rstrip("/").endswith("js"):
                        candidate = f"{path}{identifier}.{digest}.chunk.js"
                    else:
                        candidate = f"{path}{identifier}.{digest}.js"
                    resolved = _resolve_http(base_url, candidate)
                    if resolved and resolved not in seen:
                        seen.add(resolved)
                        urls.append(resolved)
    return urls


def next_manifest_urls(html: str, target_url: str) -> list[str]:
    """Guess Next.js build manifests when the page carries a build id."""
    if "/_next/" not in html and "__NEXT_DATA__" not in html:
        return []
    values = []
    build_match = re.search(r'["\']buildId["\']\s*:\s*["\']([^"\'\\]{1,120})["\']', html)
    if build_match:
        values.append(build_match.group(1))
    for match in re.finditer(r"/_next/static/([^/\"'\\]+)/_buildManifest\.js", html):
        values.append(match.group(1))
    urls = []
    try:
        parts = urlsplit(target_url)
        origin = f"{parts.scheme}://{parts.netloc}"
    except ValueError:
        return []
    for build_id in dict.fromkeys(values):
        build_id = build_id.strip()
        if not build_id or not re.fullmatch(r"[A-Za-z0-9._-]{1,120}", build_id):
            continue
        for name in ("_buildManifest.js", "_ssgManifest.js"):
            resolved = _resolve_http(origin + "/", f"/_next/static/{build_id}/{name}")
            if resolved and resolved not in urls:
                urls.append(resolved)
    return urls


def beautify_javascript(text: str) -> tuple[str, bool]:
    """Return (beautified, changed) using the installed js-beautify, else text."""
    binary = shutil.which("js-beautify")
    if not binary or not text.strip():
        return text, False
    try:
        result = subprocess.run([binary, "-s", "2", "-"], input=text, text=True,
                                capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return text, False
    if result.returncode != 0 or not result.stdout:
        return text, False
    return result.stdout, result.stdout != text


def _obfuscation_flags(text: str) -> dict:
    lines = text.splitlines() or [""]
    longest = max((len(line) for line in lines), default=0)
    average = len(text) / max(1, len(lines))
    minified = len(lines) <= 3 and len(text) > 2000 or longest > 2000 or average > 500
    escapes = len(re.findall(r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}", text))
    string_array = len(re.findall(r"\[['\"][^'\"]{1,80}['\"]\s*,\s*['\"]", text))
    obfuscated = escapes >= 20 or (string_array >= 10 and re.search(r"\beval\s*\(", text) is not None)
    return {"minified": bool(minified), "obfuscated_suspected": bool(obfuscated)}


# ---------------------------------------------------------------------------
# Scanner


@dataclass
class HttpResult:
    url: str
    status: int = 0
    final_url: str = ""
    content_type: str = ""
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    error: str = ""


class ScopedRedirect(HTTPRedirectHandler):
    def __init__(self, allowed, errors: list[dict]):
        self.allowed = allowed
        self.errors = errors

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urljoin(req.full_url, newurl)
        if not self.allowed(resolved):
            self.errors.append({"url": resolved, "error": "redirect outside scope"})
            return None
        return super().redirect_request(req, fp, code, msg, headers, resolved)


class Scanner:
    def __init__(self, target: str, allow_domains: list[str], exact_only: bool,
                 output_dir: Path, max_files: int = 0, max_file_bytes: int = 0,
                 include_sourcemaps: bool = True, include_lazy: bool = True,
                 beautify: bool = True, request_timeout: int = 20,
                 browser: bool = False, browser_wait: int = 3, browser_scroll: bool = True):
        self.target = target
        parts = urlsplit(target)
        self.target_host = (parts.hostname or "").lower()
        self.allow_domains = [domain.strip().lower().lstrip("*.") for domain in allow_domains
                              if domain and domain.strip()]
        if not self.allow_domains and self.target_host:
            self.allow_domains = [self.target_host]
        self.exact_only = exact_only
        self.output_dir = Path(output_dir)
        self.max_files = max_files
        self.max_file_bytes = max_file_bytes
        self.include_sourcemaps = include_sourcemaps
        self.include_lazy = include_lazy
        self.beautify = beautify
        self.request_timeout = request_timeout
        self.browser = browser
        self.browser_wait = browser_wait
        self.browser_scroll = browser_scroll
        self.session_headers = _session_headers()
        self.browser_seen: set[str] = set()
        self.browser_stats: dict = {}
        self.errors: list[dict] = []
        self.skipped_out_of_scope: list[dict] = []
        self.opener = build_opener(ProxyHandler(), ScopedRedirect(self.allowed, self.errors))
        self.queue: deque[tuple[str, str, str]] = deque()
        self.planned: set[str] = set()
        self.fetched = 0
        self.assets: list[dict] = []
        self.endpoint_info: dict[str, dict] = {}
        self.routes: dict[str, dict] = {}
        self.api_calls: dict[str, dict] = {}
        self.admin_routes: dict[str, dict] = {}
        self.params: dict[str, set[str]] = {}
        self.feature_flags: dict[tuple[str, str, str], dict] = {}
        self.comments: dict[str, dict] = {}
        self.sinks: dict[tuple, dict] = {}
        self.gadget_sources: dict[tuple[str, str], dict] = {}
        self.libraries: dict[tuple[str, str, str], dict] = {}
        self.frameworks: dict[str, dict] = {}
        self.secrets: dict[tuple[str, str], dict] = {}
        self.source_maps: dict[str, dict] = {}
        self.next_manifests: list[str] = []
        self._store_root: Path | None = None
        self._artifacts: Path | None = None
        self._heartbeat_stop = threading.Event()
        self._heartbeat: threading.Thread | None = None
        self._started = time.monotonic()

    # -- scope and HTTP ---------------------------------------------------
    def allowed(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return False
        host = parts.hostname.lower().rstrip(".")
        for domain in self.allow_domains:
            if host == domain:
                return True
            if not self.exact_only and domain and host.endswith("." + domain):
                return True
        return False

    def _fetch(self, url: str, referer: str = "") -> HttpResult:
        headers = dict(BUILTIN_HEADERS)
        headers.update(self.session_headers)
        if referer:
            headers["Referer"] = referer
        request = Request(url, headers=headers, method="GET")
        try:
            response = self.opener.open(request, timeout=max(1, self.request_timeout))
        except HTTPError as exc:
            body = b""
            try:
                header_map = {key.lower(): value for key, value in (exc.headers or {}).items()}
                content_type = (exc.headers.get_content_type() if exc.headers else "") or ""
            except Exception:
                header_map, content_type = {}, ""
            return HttpResult(url, status=exc.code, final_url=url, content_type=content_type,
                              headers=header_map, body=body, error=f"HTTP {exc.code}")
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            message = getattr(exc, "reason", exc)
            return HttpResult(url, error=f"{type(exc).__name__}: {message}"[:300])
        try:
            status = int(getattr(response, "status", 0) or 0)
            final_url = response.geturl() or url
            content_type = (response.headers.get_content_type() if response.headers else "") or ""
            header_map = {key.lower(): value for key, value in response.headers.items()} if response.headers else {}
            limit = self.max_file_bytes
            if limit and limit > 0:
                body = response.read(limit + 1)
                if len(body) > limit:
                    return HttpResult(url, status=status, final_url=final_url,
                                      content_type=content_type, headers=header_map,
                                      error=f"response exceeds max_file_bytes ({limit})")
            else:
                body = response.read()
        except (OSError, TimeoutError, ValueError) as exc:
            return HttpResult(url, error=f"{type(exc).__name__}: {exc}"[:300])
        finally:
            try:
                response.close()
            except Exception:
                pass
        encoding = (header_map.get("content-encoding") or "").lower().strip()
        try:
            if encoding == "gzip":
                body = gzip.decompress(body)
            elif encoding == "deflate":
                try:
                    body = zlib.decompress(body)
                except zlib.error:
                    body = zlib.decompress(body, -zlib.MAX_WBITS)
        except (OSError, zlib.error):
            pass
        return HttpResult(url, status=status, final_url=final_url or url,
                          content_type=content_type, headers=header_map, body=body)

    def _enqueue(self, url: str, kind: str, referer: str = "", details: str = "") -> None:
        resolved = _resolve_http(self.target, url)
        if not resolved:
            return
        if not self.allowed(resolved):
            if len(self.skipped_out_of_scope) < 500:
                self.skipped_out_of_scope.append({"url": resolved, "kind": kind, "reason": "outside scope"})
            return
        if self.browser and resolved in self.browser_seen:
            return
        key = f"{kind}|{resolved}|{details}"
        if key in self.planned:
            return
        self.planned.add(key)
        self.queue.append((resolved, kind, referer))

    # -- storage ----------------------------------------------------------
    def _setup_store(self) -> None:
        host = _sanitize_path(self.target_host or "target")
        digest = hashlib.sha256(self.target.encode()).hexdigest()[:12]
        self._store_root = self.output_dir / host / digest
        self._artifacts = self._store_root / "artifacts"
        self._artifacts.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self._store_root.chmod(0o700)
            self._artifacts.chmod(0o700)
        except OSError:
            pass

    def _store_bytes(self, data: bytes, hint: str, suffix: str) -> str:
        assert self._artifacts is not None and self._store_root is not None
        digest = hashlib.sha256(hint.encode("utf-8", "replace")).hexdigest()[:12]
        name = f"{digest}-{_sanitize_path(hint.split('|')[-1])}{suffix}"
        path = self._artifacts / name
        path.write_bytes(data)
        try:
            path.chmod(0o600)
        except OSError:
            pass
        return path.relative_to(self._store_root).as_posix()

    def _store_js(self, text: str, url: str, kind: str, original_source: str = "") -> dict:
        hint = f"{url}|{kind}|{original_source}"
        stored = self._store_bytes(text.encode("utf-8", "replace"), hint, ".js")
        entry = {"stored_as": stored, "beautified_as": "", "beautified": False}
        flags = _obfuscation_flags(text)
        entry.update(flags)
        if self.beautify:
            beautified, changed = beautify_javascript(text)
            if changed:
                relative = self._store_bytes(beautified.encode("utf-8", "replace"),
                                             hint + "|beautified", ".beautified.js")
                entry["beautified_as"] = relative
                entry["beautified"] = True
        return entry

    # -- merge analysis ---------------------------------------------------
    def _merge(self, analysis: dict, source_url: str, original_source: str = "") -> None:
        for entry in analysis.get("endpoints", []):
            url = entry["url"]
            target = self.endpoint_info.setdefault(url, {"contexts": set(), "methods": set(),
                                                         "line": entry.get("line", 0),
                                                         "source_urls": set()})
            target["contexts"].update(entry.get("contexts", []))
            target["methods"].update(entry.get("methods", []))
            target["source_urls"].add(source_url)
            target["line"] = min(target["line"], entry.get("line", 0)) if target["line"] else entry.get("line", 0)
        for route in analysis.get("routes", []):
            self.routes[route["url"]] = route
        for call in analysis.get("api_calls", []):
            self.api_calls[call["url"]] = call
        for admin in analysis.get("admin_routes", []):
            self.admin_routes[admin["url"]] = admin
        for name, urls in analysis.get("params", {}).items():
            self.params.setdefault(name, set()).update(urls)
        for flag in analysis.get("feature_flags", []):
            key = (flag["source_url"], flag["name"].casefold(), flag["value"].casefold())
            self.feature_flags.setdefault(key, flag)
        for comment in analysis.get("comments", []):
            key = f"{comment['source_url']}|{comment['text']}"
            self.comments.setdefault(key, comment)
        for sink in analysis.get("sinks", []):
            key = (sink["source_url"], sink["kind"], sink["function"],
                   hashlib.sha256(sink["snippet"].encode()).hexdigest()[:12])
            self.sinks.setdefault(key, sink)
        for source in analysis.get("gadget_sources", []):
            key = (source["source_url"], source["kind"])
            self.gadget_sources.setdefault(key, source)
        for library in analysis.get("libraries", []):
            key = (library["source_url"], library["name"].casefold(), library["version"])
            self.libraries.setdefault(key, library)
        for framework in analysis.get("frameworks", []):
            entry = self.frameworks.setdefault(framework["name"], {"name": framework["name"], "evidence": []})
            for evidence in framework["evidence"]:
                if evidence not in entry["evidence"] and len(entry["evidence"]) < 10:
                    entry["evidence"].append(evidence)
        for secret in analysis.get("secrets", []):
            key = (source_url, secret["sha256"])
            if key in self.secrets:
                continue
            if original_source:
                secret = {**secret, "original_source": original_source}
            self.secrets[key] = secret
        for skipped in analysis.get("skipped", []):
            if len(self.skipped_out_of_scope) < 500:
                self.skipped_out_of_scope.append(skipped)

    def _analyze_text(self, text: str, source_url: str, original_source: str = "") -> None:
        analysis = analyze_javascript(text, source_url, self.allowed)
        self._merge(analysis, source_url, original_source)

    # -- processing -------------------------------------------------------
    def _process_html(self, text: str, page_url: str) -> None:
        external, inline = html_scripts(text)
        for reference in external:
            resolved = _resolve_http(page_url, reference)
            if resolved:
                self._enqueue(resolved, "script", referer=page_url)
        for index, block in enumerate(inline, 1):
            code = block["code"]
            if not code.strip():
                continue
            original = f"inline-{index}.js"
            analysis = analyze_javascript(code, page_url, self.allowed)
            self._merge(analysis, page_url, original)
            stored = self._store_js(code, page_url + f"|inline-{index}", "inline", original)
            self.assets.append({"url": page_url, "kind": "inline", "original_source": original,
                                "status": 0, "bytes": len(code.encode("utf-8", "replace")),
                                "sha256": hashlib.sha256(code.encode()).hexdigest(),
                                "content_type": "text/javascript", **stored})
            for map_ref in source_map_refs(code):
                self._handle_source_map_ref(map_ref, page_url, page_url, original)
        if self.include_lazy:
            for block in inline:
                for candidate in lazy_candidates(block["code"], page_url):
                    self._enqueue(candidate, "script", referer=page_url)
            for candidate in lazy_candidates(text, page_url):
                self._enqueue(candidate, "script", referer=page_url)
            for candidate in next_manifest_urls(text, page_url):
                if candidate not in self.next_manifests:
                    self.next_manifests.append(candidate)
                    self._enqueue(candidate, "script", referer=page_url)
        # Framework hints in the HTML shell itself.
        for name, patterns in FRAMEWORK_PATTERNS.items():
            for pattern in patterns:
                match = re.search(pattern, text, re.IGNORECASE)
                if match:
                    entry = self.frameworks.setdefault(name, {"name": name, "evidence": []})
                    snippet = _line_snippet(text, match.start(), 140)
                    if snippet not in entry["evidence"] and len(entry["evidence"]) < 10:
                        entry["evidence"].append(snippet)
                    break

    def _handle_source_map_ref(self, reference: str, js_url: str, source_url: str,
                               original_source: str = "") -> None:
        reference = reference.strip()
        if not reference:
            return
        if reference.startswith("data:"):
            data = inline_data_map(reference)
            if data is not None:
                self.source_maps.setdefault(source_url, {"url": source_url, "inline": True,
                                                         "source_url": source_url,
                                                         "original_source": original_source})
                self._process_source_map(data, source_url, original_source=original_source)
            return
        resolved = _resolve_http(js_url, reference)
        if not resolved:
            return
        entry = {"url": resolved, "source_url": source_url, "original_source": original_source}
        self.source_maps.setdefault(resolved, entry)
        if self.include_sourcemaps:
            self._enqueue(resolved, "sourcemap", referer=js_url)

    def _process_source_map(self, data: dict, map_url: str,
                            original_source: str = "") -> None:
        sources = data.get("sources")
        if not isinstance(sources, list):
            sources = []
        contents = data.get("sourcesContent")
        if not isinstance(contents, list):
            contents = []
        for index, content in enumerate(contents):
            if not isinstance(content, str) or not content:
                continue
            name = str(sources[index]) if index < len(sources) else f"source-{index}.js"
            self._analyze_text(content, map_url, name)
            stored = self._store_js(content, map_url + f"|source-{index}", "sourcemap_source", name)
            self.assets.append({"url": map_url, "kind": "sourcemap_source",
                                "original_source": name, "status": 0,
                                "bytes": len(content.encode("utf-8", "replace")),
                                "sha256": hashlib.sha256(content.encode("utf-8", "replace")).hexdigest(),
                                "content_type": "text/javascript", **stored})

    def _process_script(self, text: str, url: str, status: int, content_type: str) -> None:
        stored = self._store_js(text, url, "script")
        self.assets.append({"url": url, "kind": "script", "original_source": "",
                            "status": status, "bytes": len(text.encode("utf-8", "replace")),
                            "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
                            "content_type": content_type, **stored})
        self._analyze_text(text, url)
        for reference in source_map_refs(text):
            self._handle_source_map_ref(reference, url, url)
        if self.include_lazy:
            for candidate in lazy_candidates(text, url):
                self._enqueue(candidate, "script", referer=url)

    def _process_sourcemap_asset(self, data: bytes, url: str, status: int, content_type: str) -> None:
        stored = self._store_bytes(data, url + "|map", ".map")
        parsed = None
        try:
            parsed = json.loads(data.decode("utf-8", "replace"))
        except ValueError:
            parsed = None
        self.assets.append({"url": url, "kind": "sourcemap", "original_source": "",
                            "status": status, "bytes": len(data),
                            "sha256": hashlib.sha256(data).hexdigest(),
                            "content_type": content_type, "stored_as": stored,
                            "beautified_as": "", "beautified": False, "minified": False,
                            "obfuscated_suspected": False})
        if not isinstance(parsed, dict):
            self.errors.append({"url": url, "error": "source map is not valid JSON"})
            return
        self._process_source_map(parsed, url)

    # -- run --------------------------------------------------------------
    def _heartbeat_loop(self) -> None:
        while not self._heartbeat_stop.wait(15):
            print(f"js-analyze: running ({int(time.monotonic() - self._started)}s elapsed)",
                  file=sys.stderr, flush=True)

    def _browser_capture(self, target: str) -> bool:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise RuntimeError(
                "browser capture requires the Python playwright package and Chromium") from exc
        proxy_url = (os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or "").strip()
        args = ["--disable-dev-shm-usage"]
        launch_kwargs: dict = {"headless": True}
        if proxy_url:
            launch_kwargs["proxy"] = {"server": proxy_url}
            # Route even loopback through Warden's meter proxy, and accept the
            # meter's per-job CA; the proxy still verifies upstream TLS.
            args.extend(["--proxy-bypass-list=<-loopback>", "--ignore-certificate-errors"])
        launch_kwargs["args"] = args
        page_url = target
        html = ""
        records: list[dict] = []
        response_urls: set[str] = set()
        responses: list = []
        request_state = {"count": 0, "limit_reported": False}
        try:
            with sync_playwright() as playwright:
                try:
                    browser = playwright.chromium.launch(**launch_kwargs)
                except Exception as exc:  # noqa: BLE001
                    raise RuntimeError(
                        f"browser launch failed: {type(exc).__name__}: {exc}"[:300]) from exc
                try:
                    context_options = {
                        "ignore_https_errors": bool(proxy_url),
                        "service_workers": "block",
                        "user_agent": USER_AGENT,
                    }
                    if self.session_headers:
                        context_options["extra_http_headers"] = dict(self.session_headers)
                    context = browser.new_context(**context_options)
                    context.add_init_script(
                        "try { window.WebSocket = function () {"
                        " throw new Error('WebSocket disabled by Warden js-analyze'); }; } catch (e) {}"
                    )

                    def route_request(route):
                        request_url = route.request.url
                        try:
                            scheme = urlsplit(request_url).scheme
                        except ValueError:
                            scheme = ""
                        if scheme in {"http", "https"}:
                            if not self.allowed(request_url):
                                if len(self.skipped_out_of_scope) < 500:
                                    self.skipped_out_of_scope.append({
                                        "url": request_url, "kind": "browser_request",
                                        "reason": "outside scope"})
                                route.abort("blockedbyclient")
                                return
                            if self.max_files and request_state["count"] >= self.max_files:
                                if not request_state["limit_reported"]:
                                    request_state["limit_reported"] = True
                                    self.errors.append({
                                        "url": request_url,
                                        "error": f"max_files limit ({self.max_files}) reached"})
                                route.abort("blockedbyclient")
                                return
                            request_state["count"] += 1
                        route.continue_()

                    context.route("**/*", route_request)

                    def on_response(response):
                        try:
                            response_url = response.url
                            if (urlsplit(response_url).scheme in {"http", "https"}
                                    and self.allowed(response_url)
                                    and response_url not in response_urls):
                                response_urls.add(response_url)
                                responses.append(response)
                        except Exception:
                            pass

                    context.on("response", on_response)
                    page = context.new_page()
                    try:
                        page.goto(target, wait_until="domcontentloaded",
                                  timeout=max(1000, self.request_timeout * 1000))
                    except Exception as exc:  # noqa: BLE001
                        self.errors.append({"url": target,
                                            "error": f"browser navigation: {type(exc).__name__}: {exc}"[:300]})
                    try:
                        page.wait_for_load_state(
                            "networkidle", timeout=min(5000, max(1000, self.request_timeout * 1000)))
                    except Exception:
                        pass
                    if self.browser_scroll:
                        for _ in range(4):
                            try:
                                page.evaluate(
                                    "window.scrollTo(0, document.body ? document.body.scrollHeight : "
                                    "document.documentElement.scrollHeight)")
                                page.wait_for_timeout(250)
                            except Exception:
                                break
                        try:
                            page.wait_for_load_state(
                                "networkidle", timeout=min(3000, max(1000, self.request_timeout * 1000)))
                        except Exception:
                            pass
                    if self.browser_wait:
                        try:
                            page.wait_for_timeout(min(60, self.browser_wait) * 1000)
                        except Exception:
                            pass
                    try:
                        candidate = page.url
                        if candidate.startswith(("http://", "https://")) and self.allowed(candidate):
                            page_url = candidate
                        html = page.content()
                    except Exception as exc:  # noqa: BLE001
                        self.errors.append({"url": target,
                                            "error": f"browser page read: {type(exc).__name__}: {exc}"[:300]})
                    # Read response bodies before the browser context closes.
                    for response in responses:
                        try:
                            response_url = response.url
                            status = int(response.status or 0)
                            headers = response.headers or {}
                            content_type = (headers.get("content-type") or "").strip()
                            base_type = content_type.split(";", 1)[0].strip().lower()
                            path = urlsplit(response_url).path.lower()
                            is_map = path.endswith(".map")
                            is_doc = (response.request.resource_type == "document"
                                      or "html" in base_type)
                            is_js = ("javascript" in base_type or "ecmascript" in base_type
                                     or _looks_like_js_url(response_url))
                            if not (is_map or is_doc or is_js):
                                continue
                            record = {"url": response_url, "status": status,
                                      "content_type": content_type,
                                      "kind": "document" if is_doc else ("sourcemap" if is_map else "script"),
                                      "body": None}
                            if record["kind"] != "document" and status < 400:
                                length_header = headers.get("content-length")
                                if (self.max_file_bytes and length_header
                                        and str(length_header).isdigit()
                                        and int(length_header) > self.max_file_bytes):
                                    record["error"] = (
                                        f"response exceeds max_file_bytes ({self.max_file_bytes})")
                                else:
                                    body = response.body()
                                    if self.max_file_bytes and len(body) > self.max_file_bytes:
                                        record["error"] = (
                                            f"response exceeds max_file_bytes ({self.max_file_bytes})")
                                    else:
                                        record["body"] = body
                            records.append(record)
                        except Exception as exc:  # noqa: BLE001
                            self.errors.append({
                                "url": response.url,
                                "error": f"browser response read: {type(exc).__name__}: {exc}"[:300]})
                finally:
                    try:
                        browser.close()
                    except Exception:
                        pass
        except RuntimeError:
            raise
        except Exception as exc:  # noqa: BLE001
            self.errors.append({"url": target,
                                "error": f"browser capture failed: {type(exc).__name__}: {exc}"[:300]})
            return False
        self.browser_stats = {"requests": request_state["count"]}
        self.fetched += request_state["count"]
        self.browser_seen = {record["url"] for record in records}
        if self.allowed(page_url):
            self.browser_seen.add(page_url)
        doc_status = next((record["status"] for record in records
                           if record["kind"] == "document" and record["status"]), 200)
        if html.strip() and self.allowed(page_url):
            encoded_html = html.encode("utf-8", "replace")
            self.assets.append({
                "url": page_url, "kind": "page", "original_source": "",
                "status": doc_status, "bytes": len(encoded_html),
                "sha256": hashlib.sha256(encoded_html).hexdigest(),
                "content_type": "text/html", "stored_as": "", "beautified_as": "",
                "beautified": False, "minified": False, "obfuscated_suspected": False,
            })
            try:
                self._process_html(html, page_url)
            except Exception as exc:  # noqa: BLE001
                self.errors.append({"url": page_url,
                                    "error": f"analysis failed: {type(exc).__name__}: {exc}"[:300]})
        for record in records:
            url = record["url"]
            status = record["status"]
            kind = record["kind"]
            if kind == "document":
                continue
            try:
                if status >= 400:
                    self.errors.append({"url": url, "error": f"HTTP {status}"})
                    self.assets.append({
                        "url": url, "kind": "sourcemap" if kind == "sourcemap" else "script",
                        "original_source": "", "status": status, "bytes": 0, "sha256": "",
                        "content_type": record["content_type"], "stored_as": "",
                        "beautified_as": "", "beautified": False, "minified": False,
                        "obfuscated_suspected": False})
                    continue
                if record.get("error"):
                    self.errors.append({"url": url, "error": record["error"]})
                    continue
                body = record.get("body")
                if body is None:
                    continue
                if kind == "sourcemap":
                    self._process_sourcemap_asset(body, url, status, record["content_type"])
                    continue
                text = body.decode("utf-8", "replace")
                if not text.strip():
                    continue
                if _looks_like_html(text, record["content_type"]):
                    self.errors.append({"url": url,
                                        "error": "HTML returned where JavaScript was expected"})
                    continue
                self._process_script(text, url, status, record["content_type"])
            except Exception as exc:  # noqa: BLE001
                self.errors.append({"url": url,
                                    "error": f"analysis failed: {type(exc).__name__}: {exc}"[:300]})
        return bool(html.strip()) or any(record["status"] > 0 for record in records)

    def run(self) -> int:
        self._setup_store()
        self._heartbeat = threading.Thread(target=self._heartbeat_loop, daemon=True)
        self._heartbeat.start()
        target = self.target
        if target.startswith("//"):
            target = "https:" + target
        target_failed = False
        browser_error = ""
        if self.browser:
            try:
                if not self._browser_capture(target):
                    target_failed = True
            except RuntimeError as exc:
                browser_error = str(exc)
                self.errors.append({"url": target, "error": browser_error})
                target_failed = True
        else:
            self._enqueue(target, "target", details="start")
        while not browser_error and self.queue:
            url, kind, referer = self.queue.popleft()
            if self.max_files and self.fetched >= self.max_files:
                self.errors.append({"url": url, "error": f"max_files limit ({self.max_files}) reached"})
                break
            result = self._fetch(url, referer)
            self.fetched += 1
            if result.error and not result.status:
                self.errors.append({"url": url, "error": result.error})
                if url == target:
                    target_failed = True
                continue
            if result.status >= 400:
                self.errors.append({"url": url, "error": result.error or f"HTTP {result.status}"})
                if kind in {"script", "sourcemap", "lazy_chunk"}:
                    self.assets.append({
                        "url": url, "kind": "sourcemap" if kind == "sourcemap" else "script",
                        "original_source": "", "status": result.status, "bytes": 0, "sha256": "",
                        "content_type": result.content_type, "stored_as": "", "beautified_as": "",
                        "beautified": False, "minified": False, "obfuscated_suspected": False})
                continue
            if result.error:
                self.errors.append({"url": url, "error": result.error})
                if url == target:
                    target_failed = True
                continue
            text = result.body.decode("utf-8", "replace")
            is_html = (_looks_like_html(text, result.content_type)
                       or "html" in result.content_type.lower()
                       or ("javascript" not in result.content_type.lower()
                           and not _looks_like_js_url(result.final_url or url)
                           and not (urlsplit(url).path.lower().endswith(".map"))
                           and not result.content_type.lower().startswith(("application/json", "text/plain"))))
            try:
                if kind == "sourcemap":
                    if result.status == 0:
                        continue
                    self._process_sourcemap_asset(result.body, url, result.status, result.content_type)
                elif kind == "target" and is_html:
                    self.assets.append({"url": result.final_url or url, "kind": "page",
                                        "original_source": "", "status": result.status,
                                        "bytes": len(result.body),
                                        "sha256": hashlib.sha256(result.body).hexdigest(),
                                        "content_type": result.content_type, "stored_as": "",
                                        "beautified_as": "", "beautified": False,
                                        "minified": False, "obfuscated_suspected": False})
                    if result.status and result.status < 400 and text.strip():
                        self._process_html(text, result.final_url or url)
                elif kind == "target" and not is_html and urlsplit(url).path.lower().endswith(".map"):
                    if result.status and result.status < 400:
                        self._process_sourcemap_asset(result.body, url, result.status, result.content_type)
                else:
                    if result.status == 0:
                        continue
                    if _looks_like_html(text, result.content_type):
                        self.errors.append({"url": url, "error": "HTML returned where JavaScript was expected"})
                        continue
                    self._process_script(text, url, result.status, result.content_type)
            except Exception as exc:  # noqa: BLE001 - one bad asset must not stop the scan
                self.errors.append({"url": url, "error": f"analysis failed: {type(exc).__name__}: {exc}"[:300]})
            if self.fetched % 10 == 0:
                print(f"js-analyze: fetched {self.fetched} resource(s), "
                      f"{len(self.routes)} route(s), {len(self.secrets)} secret match(es)",
                      file=sys.stderr, flush=True)
        self._heartbeat_stop.set()
        if self._heartbeat is not None:
            self._heartbeat.join(timeout=1)
        report = self._build_report()
        self._write_report(report)
        self._emit(report)
        if browser_error:
            print(f"js-analyze: {browser_error}", file=sys.stderr, flush=True)
            return 1 if not self.assets else 0
        if target_failed and not self.assets:
            print("js-analyze: target fetch failed with no assets; treating as empty result",
                  file=sys.stderr, flush=True)
            return 0
        return 0

    # -- report and records ----------------------------------------------
    def _build_report(self) -> dict:
        api_versions = sorted({call["version"] for call in self.api_calls.values() if call.get("version")},
                              key=lambda value: _version_tuple(value) or (0,))
        old_versions = []
        if len(api_versions) > 1:
            numeric = sorted(api_versions, key=lambda value: _version_tuple(value) or (0,))
            latest = (max((_version_tuple(value) or (0,)) for value in numeric))
            old_versions = [value for value in numeric if (_version_tuple(value) or (0,)) < latest]
        api_groups: dict[str, list[str]] = {}
        for call in self.api_calls.values():
            api_groups.setdefault(call["group"], [])
            if call["url"] not in api_groups[call["group"]]:
                api_groups[call["group"]].append(call["url"])
        features: dict[str, list[str]] = {}
        for url in self.routes:
            category = _feature_category(urlsplit(url).path or "/")
            features.setdefault(category, [])
            if url not in features[category]:
                features[category].append(url)
        params = {name: sorted(urls) for name, urls in sorted(self.params.items())}
        gadget_map = []
        sources_by_url: dict[str, set[str]] = {}
        for (url, kind), entry in self.gadget_sources.items():
            sources_by_url.setdefault(url, set()).add(kind)
        for sink in self.sinks.values():
            gadgets = sorted(sources_by_url.get(sink["source_url"], set()))
            if gadgets:
                gadget_map.append({"source_url": sink["source_url"], "line": sink["line"],
                                   "function": sink["function"], "sink": sink["kind"],
                                   "sources": gadgets})
        exposed_maps = sorted(url for url in self.source_maps
                              if any(asset["url"] == url and asset["kind"] == "sourcemap"
                                     and 0 < asset["status"] < 400 for asset in self.assets))
        secrets = sorted(self.secrets.values(),
                         key=lambda item: (item["source_url"], item["line"], item["kind"], item["sha256"]))
        report = {
            "schema": 1,
            "tool": "js-analyze",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "target": self.target,
            "capture": {
                "mode": "browser" if self.browser else "http",
                **({"engine": "chromium", "wait_seconds": self.browser_wait,
                    "scroll": self.browser_scroll,
                    "requests": self.browser_stats.get("requests", 0)}
                   if self.browser else {}),
            },
            "scope": {"allow_domains": self.allow_domains, "exact_only": self.exact_only},
            "store": {"report": str((self._store_root or Path(".")) / "report.json"),
                      "artifacts": str(self._artifacts or Path("."))},
            "assets": sorted(self.assets, key=lambda item: (item.get("url", ""), item.get("kind", ""),
                                                             item.get("original_source", ""))),
            "errors": self.errors[:1000],
            "skipped_out_of_scope": self.skipped_out_of_scope[:500],
            "frameworks": sorted(self.frameworks.values(), key=lambda item: item["name"]),
            "libraries": sorted(self.libraries.values(),
                                key=lambda item: (item["name"].casefold(), item["version"],
                                                  item["source_url"])),
            "endpoints": sorted(
                [{"url": url, "line": entry.get("line", 0),
                  "contexts": sorted(entry["contexts"]), "methods": sorted(entry["methods"]),
                  "source_urls": sorted(entry.get("source_urls", []))}
                 for url, entry in self.endpoint_info.items()],
                key=lambda item: item["url"]),
            "routes": sorted(self.routes.values(), key=lambda item: item["url"]),
            "admin_routes": sorted(self.admin_routes.values(), key=lambda item: item["url"]),
            "params": params,
            "api": {"versions": api_versions, "older_versions": old_versions,
                    "groups": {key: sorted(value) for key, value in sorted(api_groups.items())},
                    "calls": sorted(self.api_calls.values(), key=lambda item: item["url"])},
            "feature_map": {key: sorted(value) for key, value in sorted(features.items())},
            "feature_flags": sorted(self.feature_flags.values(),
                                    key=lambda item: (item["name"].casefold(), item["source_url"],
                                                      item["line"])),
            "comments": sorted(self.comments.values(),
                               key=lambda item: (item["source_url"], item["line"], item["text"])),
            "dangerous_functions": sorted(self.sinks.values(),
                                          key=lambda item: (item["source_url"], item["line"],
                                                             item["kind"], item["function"])),
            "gadget_sources": sorted(self.gadget_sources.values(),
                                     key=lambda item: (item["source_url"], item["kind"])),
            "gadgets": gadget_map,
            "source_maps": sorted(self.source_maps.values(), key=lambda item: item["url"]),
            "exposed_source_maps": exposed_maps,
            "secrets": secrets,
            "counts": {
                "assets": len(self.assets),
                "endpoints": len(self.endpoint_info),
                "routes": len(self.routes),
                "params": len(self.params),
                "feature_flags": len(self.feature_flags),
                "comments": len(self.comments),
                "dangerous_functions": len(self.sinks),
                "libraries": len(self.libraries),
                "frameworks": len(self.frameworks),
                "secrets_known_regex": sum(1 for item in secrets if item["secret_class"] == "known_regex"),
                "secrets_high_entropy": sum(1 for item in secrets if item["secret_class"] == "high_entropy"),
            },
        }
        return report

    def _write_report(self, report: dict) -> None:
        if self._store_root is None:
            return
        path = self._store_root / "report.json"
        temporary = path.with_name(".report.json.tmp")
        temporary.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        try:
            temporary.chmod(0o600)
        except OSError:
            pass
        os.replace(temporary, path)
        print(f"js-analyze: stored report {path}", file=sys.stderr, flush=True)

    def _emit(self, report: dict) -> None:
        records: list[dict] = []
        endpoints: dict[str, dict] = {}
        for url, entry in self.endpoint_info.items():
            endpoints[url] = {"type": "ENDPOINT", "url": url, "source": "js-analyze"}
        for asset in self.assets:
            if asset["kind"] in {"script", "sourcemap"} and self.allowed(asset["url"]):
                record = endpoints.setdefault(asset["url"], {"type": "ENDPOINT", "url": asset["url"],
                                                             "source": "js-analyze"})
                if 0 < asset.get("status", 0) < 600 and asset["kind"] in {"script", "sourcemap"}:
                    record.setdefault("status_code", int(asset["status"]))
        records.extend(endpoints.values())

        seen_findings: set[tuple[str, str]] = set()

        def add_finding(url: str, name: str, severity: str, rule: str, **extra) -> None:
            if not self.allowed(url):
                return
            key = (url, rule)
            if key in seen_findings:
                return
            seen_findings.add(key)
            record = {"type": "FINDING", "url": url, "name": name[:180],
                      "severity": severity, "rule": rule[:240], "source": "js-analyze"}
            record.update({key: value for key, value in extra.items()
                           if value not in (None, "", [], {})})
            records.append(record)

        for secret in report["secrets"]:
            url = secret["source_url"]
            digest = secret["sha256"]
            if secret["secret_class"] == "high_entropy":
                add_finding(
                    url, f"High-entropy string ({secret['length']} chars)", "unknown",
                    f"js-analyze:entropy:{digest[:12]}",
                    secret_class="high_entropy", sha256=digest, line=secret["line"],
                    original_source=secret.get("original_source") or None)
            else:
                add_finding(
                    url, f"Secret: {secret['kind']}", secret["severity"],
                    f"js-analyze:secret:{secret['kind']}:{digest[:12]}",
                    secret_class="known_regex", sha256=digest, line=secret["line"],
                    original_source=secret.get("original_source") or None)

        for map_url in report["exposed_source_maps"]:
            asset = next((item for item in self.assets
                          if item["url"] == map_url and item["kind"] == "sourcemap"), None)
            digest = (asset or {}).get("sha256", hashlib.sha256(map_url.encode()).hexdigest())
            add_finding(map_url, "Exposed JavaScript source map", "low",
                        f"js-analyze:sourcemap:{digest[:12]}", category="source_map")

        for sink in report["dangerous_functions"]:
            if sink.get("severity") not in {"medium", "high", "critical"}:
                continue
            digest = hashlib.sha256(
                f"{sink['kind']}|{sink['function']}|{sink['snippet']}".encode()
            ).hexdigest()[:12]
            add_finding(sink["source_url"], f"JS dangerous sink: {sink['kind']}", sink["severity"],
                        f"js-analyze:sink:{sink['kind']}:{digest}",
                        category="dangerous_function", function=sink["function"] or None,
                        snippet=sink["snippet"], line=sink["line"])

        for library in report["libraries"]:
            url = library["source_url"]
            digest = hashlib.sha256(library["evidence"].encode()).hexdigest()[:8]
            advisories = library.get("advisories") or []
            if advisories:
                for advisory in advisories:
                    add_finding(
                        url,
                        f"JS library {library['name']} {library['version']}: {advisory['id']}",
                        advisory.get("severity", "info"),
                        f"js-analyze:library:{library['name'].casefold()}:{advisory['id']}:{digest}",
                        category="library", library=library["name"], version=library["version"],
                        advisory=advisory.get("title", ""), line=library.get("line"))
            elif library.get("outdated"):
                add_finding(
                    url, f"Outdated JS library {library['name']} {library['version']}", "info",
                    f"js-analyze:library:{library['name'].casefold()}:outdated:{digest}",
                    category="library", library=library["name"], version=library["version"],
                    line=library.get("line"))

        for flag in report["feature_flags"]:
            digest = hashlib.sha256(f"{flag['name']}={flag['value']}".encode()).hexdigest()[:12]
            add_finding(flag["source_url"], f"JS feature flag: {flag['name']}", "info",
                        f"js-analyze:feature-flag:{digest}", category="feature_flag",
                        snippet=_redact_text(f"{flag['name']} = {flag['value']}")[:200],
                        line=flag["line"])

        for comment in report["comments"]:
            digest = hashlib.sha256(comment["text"].encode()).hexdigest()[:12]
            add_finding(comment["source_url"], "Interesting JavaScript comment", "info",
                        f"js-analyze:comment:{digest}", category="comment",
                        snippet=comment["text"], line=comment["line"])

        for admin in report["admin_routes"]:
            path = urlsplit(admin["url"]).path or "/"
            digest = hashlib.sha256(path.encode()).hexdigest()[:12]
            add_finding(admin["url"], "JavaScript admin/internal route hint", "info",
                        f"js-analyze:admin-route:{digest}", category="admin_route",
                        snippet=path[:200], line=admin.get("line"))

        for old in report["api"]["older_versions"]:
            urls = [call["url"] for call in report["api"]["calls"] if call.get("version") == old]
            if not urls:
                continue
            url = urls[0]
            add_finding(url, f"Older API version referenced: {old}", "info",
                        f"js-analyze:api-version:{old}", category="api_version",
                        snippet=", ".join(sorted(urls)[:5])[:240])

        technologies = []
        for framework in report["frameworks"]:
            technologies.append(framework["name"])
        for library in report["libraries"]:
            technologies.append(f"{library['name']} {library['version']}".strip())
        if technologies and self.allowed(self.target):
            records.append({"type": "TECHNOLOGY", "url": self.target,
                            "technologies": list(dict.fromkeys(technologies))[:80],
                            "source": "js-analyze"})

        records.sort(key=lambda item: (
            {"ENDPOINT": 0, "FINDING": 1, "TECHNOLOGY": 2}.get(item.get("type"), 9),
            item.get("url", ""), item.get("rule", ""), item.get("name", "")))
        for record in records:
            print(json.dumps(record, separators=(",", ":"), ensure_ascii=False))


# ---------------------------------------------------------------------------
# CLI


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Warden scope-gated JS analyzer")
    parser.add_argument("--target", required=True)
    parser.add_argument("--allow-domain", action="append", default=[])
    parser.add_argument("--no-subdomains", action="store_true")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--max-files", type=int, default=0)
    parser.add_argument("--max-file-bytes", type=int, default=0)
    parser.add_argument("--request-timeout", type=int, default=20)
    parser.add_argument("--no-sourcemaps", action="store_true")
    parser.add_argument("--no-lazy", action="store_true")
    parser.add_argument("--no-beautify", action="store_true")
    parser.add_argument("--browser", action="store_true",
                        help="Capture with headless Chromium (Playwright) instead of plain HTTP")
    parser.add_argument("--browser-wait", type=int, default=3)
    parser.add_argument("--no-browser-scroll", action="store_true")
    args = parser.parse_args(argv)
    if (args.max_files < 0 or args.max_file_bytes < 0
            or not 1 <= args.request_timeout <= 3600
            or not 0 <= args.browser_wait <= 60):
        print("js-analyze: invalid numeric option", file=sys.stderr)
        return 2
    try:
        parts = urlsplit(args.target)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("target must be an HTTP(S) URL")
    except ValueError as exc:
        print(f"js-analyze: invalid target: {exc}", file=sys.stderr)
        return 2
    target = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
    domains = []
    for domain in args.allow_domain:
        domain = str(domain).strip().lower()
        if domain and not re.fullmatch(r"[a-z0-9_.:-]+", domain):
            print("js-analyze: invalid allow-domain", file=sys.stderr)
            return 2
        if domain:
            domains.append(domain)
    if not domains:
        domains = [parts.hostname]
    try:
        scanner = Scanner(
            target=target, allow_domains=domains, exact_only=args.no_subdomains,
            output_dir=Path(args.output_dir), max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
            include_sourcemaps=not args.no_sourcemaps, include_lazy=not args.no_lazy,
            beautify=not args.no_beautify, request_timeout=args.request_timeout,
            browser=args.browser, browser_wait=args.browser_wait,
            browser_scroll=not args.no_browser_scroll,
        )
        return scanner.run()
    except (OSError, RuntimeError) as exc:
        print(f"js-analyze: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
