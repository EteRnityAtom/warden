"""Framework-specific checks selected from detected technologies.

Each playbook lists low-impact discovery paths (probed with GET only) and
manual validation checks from the TBHM framework cheat sheet: Spring actuator,
Laravel .env/Telescope, Next.js _next/data, Django debug, Symfony profiler,
FastAPI OpenAPI, GraphQL, Go pprof, SSTI polyglots, deserialization markers and
JWT tests.  The data is intentionally separate from execution so the workflow
bridge and offline reports select checks from one reviewed table.
"""

from __future__ import annotations

import re

PLAYBOOKS: dict[str, dict] = {
    "spring": {
        "name": "Spring Boot",
        "aliases": ("spring", "spring boot", "springboot", "actuator"),
        "signatures": (
            r"Whitelabel Error Page",
            r"org\.springframework\.",
            r"X-Application-Context",
            r"/actuator(?:/|\b)",
        ),
        "paths": (
            {"id": "actuator", "path": "/actuator", "severity": "medium",
             "name": "Spring Boot Actuator index exposed",
             "match": r'"_links"\s*:'},
            {"id": "actuator-health", "path": "/actuator/health", "severity": "low",
             "name": "Spring Boot Actuator health exposed",
             "match": r'"status"\s*:\s*"(?:UP|DOWN|OUT_OF_SERVICE)"'},
            {"id": "actuator-env", "path": "/actuator/env", "severity": "high",
             "name": "Spring Boot Actuator env exposed",
             "match": r'"propertySources"'},
            {"id": "actuator-mappings", "path": "/actuator/mappings", "severity": "medium",
             "name": "Spring Boot Actuator mappings exposed",
             "match": r'"mappings"\s*:'},
            {"id": "actuator-heapdump", "path": "/actuator/heapdump", "severity": "high",
             "name": "Spring Boot Actuator heapdump exposed", "any_non_html": True},
            {"id": "actuator-gateway", "path": "/actuator/gateway/routes", "severity": "high",
             "name": "Spring Boot Actuator gateway routes exposed",
             "match": r'"route_id"|"predicate"'},
            {"id": "spring-error", "path": "/error", "severity": "info",
             "name": "Spring Boot error endpoint", "endpoint_only": True},
        ),
        "checks": (
            {"id": "actuator-enumeration", "kind": "exposure",
             "description": "Enumerate exposed Actuator endpoints and review env, heapdump, mappings and gateway routes."},
            {"id": "spring-expression", "kind": "injection",
             "description": "Test SpEL/template injection on authorized inputs; compare arithmetic polyglot evaluation.",
             "payloads": ("${7*7}", "#{7*7}", "*{7*7}", "${T(java.lang.Runtime).getRuntime().exec('id')}")},
        ),
    },
    "laravel": {
        "name": "Laravel",
        "aliases": ("laravel", "telescope", "ignition", "livewire", "php"),
        "signatures": (
            r"laravel_session",
            r"XSRF-TOKEN",
            r"csrf-token",
            r"Laravel\s+(?:Framework|Telescope|Ignition)",
            r"Ignition",
        ),
        "paths": (
            {"id": "env", "path": "/.env", "severity": "high",
             "name": "Laravel .env file exposed",
             "match": r"(?m)^[A-Z][A-Z0-9_]{1,}\s*="},
            {"id": "telescope", "path": "/telescope", "severity": "high",
             "name": "Laravel Telescope debug console exposed",
             "match": r"<title[^>]*>[^<]*Telescope|Laravel\s+Telescope"},
            {"id": "horizon", "path": "/horizon", "severity": "medium",
             "name": "Laravel Horizon queue dashboard exposed",
             "match": r"<title[^>]*>[^<]*Horizon|Laravel\s+Horizon"},
            {"id": "ignition", "path": "/_ignition/health-check", "severity": "medium",
             "name": "Laravel Ignition health endpoint exposed",
             "match": r'"can_execute_commands"\s*:\s*true|Ignition'},
            {"id": "laravel-log", "path": "/storage/logs/laravel.log", "severity": "high",
             "name": "Laravel log file exposed",
             "match": r"(?m)^\[\d{4}-\d{2}-\d{2}[^\]]*\]\s+\w+\."},
        ),
        "checks": (
            {"id": "debug-mode", "kind": "exposure",
             "description": "Trigger an application error and review Ignition/Whoops debug pages, stack traces and environment disclosure."},
            {"id": "telescope-requests", "kind": "exposure",
             "description": "Inspect Telescope/Horizon for captured requests, jobs, credentials and session data; verify authorization."},
            {"id": "php-deserialization", "kind": "injection",
             "description": "Look for unserialize()/cookie or queue inputs and test PHP object injection markers (O:length:\"Class\").",
             "payloads": ("O:8:\"stdClass\":0:{}", "__PHP_Incomplete_Class", "phpggc chain on an authorized input")},
        ),
    },
    "nextjs": {
        "name": "Next.js",
        "aliases": ("next.js", "nextjs", "next"),
        "signatures": (r"__NEXT_DATA__", r"/_next/static/", r"__next_f", r"x-nextjs"),
        "paths": (
            {"id": "next-data", "path": "/_next/data/{build_id}/index.json", "severity": "info",
             "name": "Next.js _next/data JSON route reachable", "needs_build_id": True,
             "match": r'"page"\s*:|"props"\s*:'},
        ),
        "checks": (
            {"id": "next-data-build", "kind": "info",
             "description": "Read buildId from __NEXT_DATA__ and review _next/data/<buildId>/<route>.json for hidden props, preview data and SSRF-style image routes."},
            {"id": "next-api-routes", "kind": "info",
             "description": "Inspect _next/static chunks and Next.js API routes for server actions, preview mode secrets and public runtime config."},
        ),
    },
    "django": {
        "name": "Django",
        "aliases": ("django", "django rest framework", "drf"),
        "signatures": (
            r"csrfmiddlewaretoken",
            r"django",
            r"You are seeing this error because you have <code>DEBUG = True</code>",
        ),
        "paths": (
            {"id": "admin", "path": "/admin/login/", "severity": "info",
             "name": "Django admin login reachable", "endpoint_only": True},
            {"id": "debug-page", "path": "/.warden-django-debug-probe-404", "severity": "high",
             "name": "Django DEBUG error page exposed",
             "match": r"DEBUG\s*=\s*True|Exception Value:|Using the URLconf defined"},
            {"id": "debug-toolbar", "path": "/__debug__/", "severity": "medium",
             "name": "Django Debug Toolbar exposed",
             "match": r"djdt|Debug Toolbar|__debug__"},
        ),
        "checks": (
            {"id": "django-debug", "kind": "exposure",
             "description": "Request a missing route and review DEBUG error pages, settings, SQL, environment variables and stack traces."},
            {"id": "django-drf", "kind": "info",
             "description": "Review DRF browsable API, schema endpoints (/api/schema/, /docs/) and object permissions with a second identity."},
        ),
    },
    "symfony": {
        "name": "Symfony",
        "aliases": ("symfony", "php"),
        "signatures": (r"symfony", r"_profiler", r"sf-toolbar", r"X-Debug-Token"),
        "paths": (
            {"id": "profiler", "path": "/_profiler", "severity": "medium",
             "name": "Symfony profiler index exposed",
             "match": r"Symfony\s+Profiler|_profiler|sf-toolbar"},
            {"id": "profiler-phpinfo", "path": "/_profiler/phpinfo", "severity": "high",
             "name": "Symfony profiler phpinfo exposed",
             "match": r"phpinfo\s*\(\)|PHP Version|PHP Credits"},
            {"id": "symfony-wdt", "path": "/_wdt/", "severity": "info",
             "name": "Symfony web debug toolbar path reachable", "endpoint_only": True},
        ),
        "checks": (
            {"id": "profiler-review", "kind": "exposure",
             "description": "Open the Symfony profiler and review request/response data, routes, queries, session tokens and env values; check production access."},
            {"id": "fragment", "kind": "info",
             "description": "Check exposed _fragment endpoints, signed fragment handling and ESI/SSI configuration."},
        ),
    },
    "fastapi": {
        "name": "FastAPI",
        "aliases": ("fastapi", "starlette", "uvicorn", "pydantic"),
        "signatures": (r"fastapi", r"swagger-ui", r'"openapi"\s*:\s*"3\.', r"redoc"),
        "paths": (
            {"id": "openapi", "path": "/openapi.json", "severity": "medium",
             "name": "FastAPI OpenAPI schema exposed",
             "match": r'"openapi"\s*:\s*"3\.'},
            {"id": "docs", "path": "/docs", "severity": "low",
             "name": "FastAPI Swagger UI exposed",
             "match": r"Swagger UI|swagger-ui"},
            {"id": "redoc", "path": "/redoc", "severity": "low",
             "name": "FastAPI ReDoc exposed",
             "match": r"Redoc|redoc.standalone"},
            {"id": "api-docs", "path": "/api/docs", "severity": "info",
             "name": "FastAPI alternate docs path", "endpoint_only": True},
        ),
        "checks": (
            {"id": "openapi-review", "kind": "info",
             "description": "Review OpenAPI paths, undocumented admin/internal routes and request schemas; test authorization and mass assignment."},
            {"id": "docs-exposure", "kind": "exposure",
             "description": "Check whether /docs, /redoc, /openapi.json and debug endpoints should be publicly reachable."},
        ),
    },
    "graphql": {
        "name": "GraphQL",
        "aliases": ("graphql", "graphiql", "apollo", "gql"),
        "signatures": (r"graphql", r"graphiql", r"/graphql\b"),
        "paths": (
            {"id": "graphql-typename", "path": "/graphql", "severity": "low",
             "name": "GraphQL endpoint answers GET __typename query",
             "probe_query": "query=%7B__typename%7D",
             "match": r'"data"\s*:\s*\{[^}]*"__typename"'},
            {"id": "graphql-introspection-get", "path": "/graphql", "severity": "medium",
             "name": "GraphQL introspection enabled over GET",
             "probe_query": "query=%7B__schema%7BqueryType%7Bname%7D%7D",
             "match": r'"__schema"\s*:\s*\{'},
            {"id": "graphiql", "path": "/graphiql", "severity": "medium",
             "name": "GraphiQL interface exposed",
             "match": r"GraphiQL|graphiql"},
        ),
        "checks": (
            {"id": "graphql-introspection", "kind": "info",
             "description": "Test introspection and schema recovery; if disabled, review field suggestions, error messages and clairvoyance-style field brute force."},
            {"id": "graphql-abuse", "kind": "info",
             "description": "Review query depth/complexity limits, alias overloading, batching, missing object-level authorization and mutation CSRF."},
            {"id": "graphql-websocket", "kind": "info",
             "description": "Check WebSocket subscriptions (graphql-ws / graphql-transport-ws) for unauthenticated events, connection_init auth bypass and channel authorization."},
        ),
    },
    "go-pprof": {
        "name": "Go pprof",
        "aliases": ("go", "pprof", "golang"),
        "signatures": (r"/debug/pprof", r"\bpprof\b", r"goroutine profile"),
        "paths": (
            {"id": "pprof-index", "path": "/debug/pprof/", "severity": "high",
             "name": "Go pprof index exposed",
             "match": r"Types of profiles available|goroutine profile|/debug/pprof/profile"},
            {"id": "pprof-cmdline", "path": "/debug/pprof/cmdline", "severity": "high",
             "name": "Go pprof cmdline exposed", "any_non_html": True},
            {"id": "pprof-goroutine", "path": "/debug/pprof/goroutine?debug=1", "severity": "medium",
             "name": "Go pprof goroutine dump exposed",
             "match": r"goroutine\s+\d+\s+\[|goroutine profile"},
            {"id": "pprof-heap", "path": "/debug/pprof/heap", "severity": "high",
             "name": "Go pprof heap profile exposed", "any_non_html": True},
        ),
        "checks": (
            {"id": "pprof-secrets", "kind": "exposure",
             "description": "Review pprof heap/goroutine/cmdline output for credentials, tokens, paths and internal hostnames; verify the port is not public."},
        ),
    },
    "jwt": {
        "name": "JWT",
        "aliases": ("jwt", "jsonwebtoken", "jose", "jwt_tool", "bearer"),
        "signatures": (
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            r"jsonwebtoken",
            r"WWW-Authenticate:\s*Bearer",
        ),
        "paths": (),
        "checks": (
            {"id": "jwt-alg", "kind": "auth",
             "description": "Test alg=none, algorithm confusion (RS256 to HS256) and missing signature verification on an authorized identity."},
            {"id": "jwt-kid", "kind": "auth",
             "description": "Test kid/jku/x5u header injection, path traversal, SQL injection and embedded key URL fetching."},
            {"id": "jwt-claims", "kind": "auth",
             "description": "Review expiry, issuer, audience, role/tenant claim tampering and token replay with a second identity."},
        ),
    },
    "ssti": {
        "name": "SSTI",
        "aliases": ("jinja", "jinja2", "twig", "freemarker", "velocity", "handlebars",
                    "mustache", "mako", "thymeleaf", "template"),
        "signatures": (r"jinja2|freemarker|thymeleaf|twig|handlebars|mako",),
        "paths": (),
        "checks": (
            {"id": "ssti-polyglots", "kind": "injection",
             "description": "Send arithmetic polyglots in reflected parameters and compare evaluated results; escalate only on authorized inputs.",
             "payloads": ("{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>", "${{7*7}}", "{7*7}", "@(7*7)")},
        ),
    },
    "deserialization": {
        "name": "Deserialization",
        "aliases": ("deserialization", "serialization", "ysoserial", "phpggc", "pickle", "marshalsec"),
        "signatures": (r"rO0AB", r"O:\d+:\"", r"__PHP_Incomplete_Class", r"gASV[A-Za-z0-9+/=]{8,}", r"aced0005"),
        "paths": (),
        "checks": (
            {"id": "deserialization-markers", "kind": "injection",
             "description": "Look for serialized object markers in cookies, parameters and tokens: Java rO0AB/aced0005, PHP O:length:\"Class\", Python pickle gASV, .NET AAEAAD.",
             "payloads": ("rO0AB", "O:8:\"stdClass\":0:{}", "gASV", "AAEAAD")},
            {"id": "deserialization-gadgets", "kind": "injection",
             "description": "Use reviewed ysoserial/phpggc chains only against authorized test inputs with a callback listener; never send blind payloads."},
        ),
    },
}


def playbook_names() -> tuple[str, ...]:
    return tuple(PLAYBOOKS)


def select_playbooks(technologies=(), text: str = "", headers: dict | None = None,
                     requested=None) -> list[str]:
    """Return selected playbook keys from technologies, page text and headers."""
    selected: list[str] = []
    requested_values = []
    if requested:
        if isinstance(requested, str):
            requested = [requested]
        requested_values = [str(value).strip().casefold() for value in requested if str(value).strip()]
    header_text = ""
    if headers:
        if isinstance(headers, dict):
            header_text = "\n".join(f"{key}: {value}" for key, value in headers.items())
        else:
            header_text = str(headers)
    haystack = f"{text or ''}\n{header_text}"
    tech_values = []
    for item in technologies or ():
        if isinstance(item, dict):
            value = item.get("name") or item.get("technology") or ""
        else:
            value = item
        if value:
            tech_values.append(str(value).casefold())
    requested_keys = set()
    for value in requested_values:
        for key, book in PLAYBOOKS.items():
            names = (key, book["name"].casefold(), *(alias.casefold() for alias in book["aliases"]))
            if value in names or any(value == name or value in name for name in names):
                requested_keys.add(key)
    for key, book in PLAYBOOKS.items():
        matched = key in requested_keys
        if not matched:
            names = (key, book["name"].casefold(), *(alias.casefold() for alias in book["aliases"]))
            for technology in tech_values:
                if any(name and (technology == name or name in technology)
                       for name in names):
                    matched = True
                    break
        if not matched:
            for pattern in book.get("signatures", ()):
                try:
                    if re.search(pattern, haystack, re.IGNORECASE | re.DOTALL):
                        matched = True
                        break
                except re.error:
                    continue
        if matched:
            selected.append(key)
    return selected


def playbook_details(keys) -> list[dict]:
    """Public JSON-safe view of selected playbooks and their checks."""
    result = []
    for key in keys:
        book = PLAYBOOKS.get(key)
        if book is None:
            continue
        result.append({
            "id": key,
            "name": book["name"],
            "paths": [dict(entry) for entry in book.get("paths", ())],
            "checks": [{
                **{name: value for name, value in check.items() if name != "payloads"},
                **({"payloads": list(check["payloads"])} if check.get("payloads") else {}),
            } for check in book.get("checks", ())],
        })
    return result


__all__ = ["PLAYBOOKS", "playbook_details", "playbook_names", "select_playbooks"]
