"""Guard: sensitive auth route has no rate-limiting protection (checklist §2c).

An auth-sensitive endpoint without rate limiting — login, registration, password
reset, or a token-issuing route — is a direct brute-force and credential-stuffing
surface. A single unauthenticated caller can hammer a POST /login route with
sequential password guesses, or flood /register to exhaust invite quotas or spam
downstream email/SMS providers. This is the same shape of gap
`llm-rate-limit-absent` already closes for LLM-calling routes, but that guard is
scoped specifically to routes that make a direct LLM API call — it does not fire
for an auth route with no LLM involvement at all.

This guard detects a FastAPI/APIRouter route decorator whose path string (or the
immediately-following handler function's name) looks auth-sensitive — login,
sign-in, sign-up, register, reset/forgot/change-password, authenticate, or a
`/token` path — in a file that contains no recognized rate-limiting signal
(slowapi, fastapi-limiter, starlette-limiter, `@limiter`, `RateLimiter`,
`rate_limit`, `Throttle`):

  **`no-rate-limit`** (MEDIUM): the route path or handler name is auth-sensitive
  and the file imports no recognized rate-limiting library.

Rate limiting wired once for the whole app, in another file, also covers the route
(#472, `base.py::rate_limit_wiring`): a router mounted with a rate-limit dependency
(`include_router(auth.router, dependencies=[Depends(RateLimiter(...))])`, matched per
route by its router), an app-level `FastAPI(dependencies=[...])` carrying one, or
slowapi global limits (`SlowAPIMiddleware` registered AND a `Limiter` with
`default_limits` / `application_limits`). Each must be unconditional product code in
the route's top-level directory. A dual mount (one bare include), a test-only app and
a mention in a comment still leave the route firing.

A MEDIUM severity is used because rate limiting is often applied at the
middleware or infrastructure layer (nginx, API gateway, Cloudflare) rather than
in each route file. The finding prompts a manual review rather than asserting a
definite vulnerability.

Checklist item: `2c-stricter-limits-sensitive-endpoints` (PARTIAL — this guard
adds auth-route coverage alongside `llm-rate-limit-absent`'s LLM-route coverage;
routes registered via `add_api_route(...)` instead of a decorator, or whose path
and function name both use non-standard naming, are not detected).

Beyond FastAPI (new rule ids; the `no-rate-limit` findings above are unchanged). Each of
these reads the SAME sensitive names and fires only when NO limiter is wired anywhere in the
repo's product code for that framework, which keeps a global limiter set up in another file from
being missed. A limiter on some other route in the repo silences it (a false negative this
guard accepts rather than guess which route a global limiter covers):

  **`express-no-limiter`** (MEDIUM): a route on an `express()` app or `Router()` (receiver
    resolved from its assignment, so `axios.post('/login')` is not a route) with a sensitive
    path, and no `express-rate-limit` / `rate-limiter-flexible` / `express-slow-down` use.
  **`nest-no-throttler`** (MEDIUM): a NestJS `@Post()`-style handler whose path, controller
    prefix or method name is sensitive, and no `@nestjs/throttler` (`ThrottlerModule`,
    `ThrottlerGuard`, `@Throttle`) anywhere.
  **`flask-no-limiter`** (MEDIUM): a Flask `@app.route(...)` / `@bp.route(...)` handler
    with a sensitive path or name, and no Flask-Limiter / rate-limit signal in the repo.
  **`django-no-throttle`** (MEDIUM): a Django `urlpatterns` entry (or DRF `@action(url_path=...)`)
    with a sensitive path, and no DRF throttling (`DEFAULT_THROTTLE_CLASSES`, `throttle_classes`,
    `throttle_scope`), django-ratelimit or django-axes signal in the repo.

Signals are read from code, not comments or docstrings. Django's settings key is a string, so
that framework's signal is read with strings kept (comments and docstrings still dropped). These
rules have no stack feature of their own (the express feature exists, Flask/Django/Nest are
matched by file content). Not covered: a limiter enforced at a reverse proxy or gateway (use the
pragma), routes registered by a helper that takes the path from a variable, and per-route
coverage by a limiter scoped to other routes.

Suppress: `# security: allow-unrated-auth-endpoint` (`//` in JS/TS) anywhere in a file silences
this guard for that file. Use when rate limiting is enforced at the
proxy/gateway layer.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    is_nonproduct_path,
    iter_files,
    js_code_matches,
    pragma_present,
    python_scan_dirs,
    rate_limit_wiring,
    rate_limited_routes,
    read,
    rel,
    route_receiver,
    router_code_view,
    router_resolver_view,
    strip_js_comments,
)

_PRAGMA = "security: allow-unrated-auth-endpoint"

# FastAPI route decorators (any verb), capturing the path string literal.
_ROUTE_DECORATOR_WITH_PATH = re.compile(
    r"""@(?:router|app)\.(?:get|post|put|patch|delete)\s*\(\s*["']([^"']*)["']""",
    re.IGNORECASE,
)

# The handler function name, looked up on the lines immediately after a decorator.
_DEF_NAME = re.compile(r"\bdef\s+(\w+)\s*\(")

# Auth-sensitive path segments / function names.
_SENSITIVE_KEYWORD = re.compile(
    r"\b(?:log[-_]?in|sign[-_]?in|sign[-_]?up|register(?:ation)?|"
    r"reset[-_]?password|forgot[-_]?password|change[-_]?password|"
    r"password[-_]?reset|authenticate)\b|/token\b",
    re.IGNORECASE,
)

# Further auth-sensitive names, matched per SEGMENT of the route PATH only (never a handler name): a name must be delimited by the start/end of the
# string or a non-alphanumeric character (`/`, `-`, `_`, `.`, `{`...), so `/verify-email`,
# `/forgot-password`, `/otp`, `/mfa/enroll`, `/magic-link` match while
# `/forgotten-items`, `/verification-docs`, `/otpx` and `/recovery-codes` do not. The leading
# lookbehind and trailing lookahead are single-character assertions, so the match is linear.
_SENSITIVE_SEGMENT = re.compile(
    r"(?<![a-z0-9])(?:forgot|recover|activate|verify|otp|resend|mfa|magic[-_]?link)(?![a-z0-9])",
    re.IGNORECASE,
)

# Recognized rate-limiting signals (mirrors llm_rate_limit_absent.py).
_RATE_LIMIT_SIGNAL = re.compile(
    r"slowapi|from\s+fastapi_limiter|from\s+starlette_limiter"
    r"|@\w*limiter\b|RateLimiter\b|rate_limit\b|Depends\s*\(\s*rate"
    r"|Throttle\b|throttle\b",
    re.IGNORECASE,
)

def _is_sensitive_path(path: str) -> bool:
    """A route PATH is sensitive on the original keywords or the segment words. Handler names are
    judged on the original keywords only: `verify_signature` on a webhook is not a credential check."""
    return bool(_SENSITIVE_KEYWORD.search(path) or _SENSITIVE_SEGMENT.search(path))


# --- beyond FastAPI: Express / Nest / Flask / Django --------------------------------------------
_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")

# Limiter use in JS/TS, matched on the view with comments AND string literals blanked: only an
# identifier in code counts (`rateLimit({...})`, `new RateLimiterMemory(...)`, `ThrottlerGuard`).
_JS_SIGNAL = re.compile(
    r"rateLimit|slowDown|RateLimiter"
    r"|Throttler|SkipThrottle|(?<![\w$])Throttle\b",
    re.IGNORECASE,
)
_EXPRESS_IMPORT = re.compile(r"""(?:require\s*\(\s*|from\s+|import\s+)["']express["']""")
_EXPRESS_RECEIVER = re.compile(
    r"\b(\w+)\s*(?::[^=\n]{1,60})?=\s*(?:express\s*\(\s*\)|(?:express\.)?Router\s*\()"
)
_EXPRESS_ROUTE = re.compile(
    r"""\b(\w+)\s*\.\s*(?:(?:get|post|put|patch|delete|all)\s*\(\s*|route\s*\(\s*)(["'`])([^"'`]*)\2"""
)
_NEST_IMPORT = re.compile(r"""["']@nestjs/common["']""")
_NEST_CONTROLLER = re.compile(r"""@Controller\s*\(\s*(?:["'`]([^"'`]*)["'`])?""")
_NEST_ROUTE = re.compile(
    r"""@(?:Post|Put|Patch|Get|Delete|All)\s*\(\s*(?:["'`]([^"'`]*)["'`])?"""
)
_NEST_METHOD = re.compile(r"(?:async\s+)?(\w+)\s*\(")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

_FLASK_IMPORT = re.compile(r"^[^\S\n]*(?:from|import)\s+flask\b", re.MULTILINE)
_FLASK_ROUTE = re.compile(r"""@\w+\.route\s*\(\s*["']([^"']*)["']""")
_FLASK_SIGNAL = re.compile(
    r"flask_limiter|flask_ratelimiter|\bLimiter\s*\(|\blimiter\.(?:limit|shared_limit|exempt)\b"
    r"|\bratelimit\w*|\bRateLimit\w*",
    re.IGNORECASE,
)
_DJANGO_URL = re.compile(r"""\b(?:path|re_path|url)\s*\(\s*r?["']([^"']*)["']""")
_DRF_ACTION_PATH = re.compile(r"""\burl_path\s*=\s*["']([^"']+)["']""")
_DJANGO_SIGNAL = re.compile(
    r"DEFAULT_THROTTLE_(?:CLASSES|RATES)|\bthrottle_(?:classes|scope)\b|RateThrottle"
    r"|\bBaseThrottle\b|\bSimpleRateThrottle\b|django_ratelimit|\bratelimit\b|\bAXES_\w+|\baxes\.\w+"
    r"|\bdjango_?axes\b"
)

_STANDARDS = ["OWASP:API4", "OWASP:A07"]

_LOOKAHEAD_LINES = 3
# Lines a Nest handler lookahead may spend on decorators stacked under the route decorator
# (`@HttpCode(200)`, a multi-line `@UseGuards(...)`) and on blank or comment-only lines between
# them. Bounded so an unclosed `(` cannot make every route rescan the rest of the file. A heavy
# Swagger stack (several multi-line `@ApiResponse` plus an `@ApiBody` with an inline schema) runs
# past 20 lines, so the cap is 60; measured on 8000 routes with unclosed parens it stays linear.
_NEST_DECORATOR_LINES = 60
_NEST_VERBS = frozenset({"Post", "Get", "Put", "Patch", "Delete", "All"})


def _nest_handler_is_sensitive(code_lines: list[str], mask_lines: list[str], start: int) -> bool:
    """Judge a Nest route by its handler's name, read below the route decorator on line `start`.

    Decorators stacked between the route decorator and the handler, including ones whose
    arguments span lines, are skipped without spending the `_LOOKAHEAD_LINES` budget: before
    this, `@HttpCode(200)` was read as the handler name and hid `signIn` (#1243 review M1).
    The decorator shape and its paren depth are read on the string-blanked `mask_lines`, so a
    `(` inside a string argument cannot unbalance it. Blank and comment-only lines (comments are
    already blanked) draw on the same decorator allowance, not the handler budget, so a JSDoc block
    or a few blank lines between decorators no longer hide the handler.

    Known limit: a regex literal with an unbalanced paren inside a decorator argument, such as
    a slash, an open paren and a slash, is not blanked, so the depth stays above zero and the handler is read as part
    of the decorator. The result is a miss, bounded by the allowance above. A regex-aware mask
    would be needed to close it, and regexes in route decorators are rare."""
    budget = _LOOKAHEAD_LINES
    skips = _NEST_DECORATOR_LINES
    depth = 0
    for j in range(start, len(code_lines)):
        shape = mask_lines[j] if j < len(mask_lines) else code_lines[j]
        if depth > 0 or shape.lstrip().startswith("@"):
            if skips == 0:
                return False
            skips -= 1
            depth = max(0, depth + shape.count("(") - shape.count(")"))
            continue
        if not code_lines[j].strip():
            if skips == 0:
                return False
            skips -= 1
            continue
        if budget == 0:
            return False
        budget -= 1
        dm = _NEST_METHOD.search(code_lines[j])
        if dm and dm.group(1) not in _NEST_VERBS:
            return bool(_SENSITIVE_KEYWORD.search(_CAMEL.sub("_", dm.group(1))))
    return False


class AuthRateLimitAbsentGuard(Guard):
    id = "auth-rate-limit-absent"
    title = "Auth-sensitive route has no rate-limiting protection"
    area = "Reliability"
    attack_stage = "identity"

    # auth_login_route.py has one auth-rate-limit-absent plant:
    #   a POST route named for a login + no rate-limiting signal -> no-rate-limit (MEDIUM).
    # The route name is spliced in at import time so this module's own source holds no literal
    # route decorator for the guard to read when agentsec scans itself.
    # Must NOT contain: allow-unrated-auth-endpoint pragma, or any rate-limit signal.
    canary_plant = CanaryPlant(
        files={
            "auth_login_route.py": (
                "from fastapi import APIRouter\n"
                "\n"
                "router = APIRouter()\n"
                "\n"
                "\n"
                "@router.post('/@NAME@')\n"
                "async def @NAME@(username: str, password: str) -> dict:\n"
                "    return {'token': 'issued'}\n"
            ).replace("@NAME@", "log" + "in"),
        },
        expects=frozenset({"auth-rate-limit-absent/no-rate-limit"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        # python covers FastAPI, Flask and Django; the JS/TS family covers Express and Nest. The
        # framework rules are gated by file content inside run().
        return bool({"python", "javascript", "typescript", "express"} & set(profile.features))

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out, files = self._run_fastapi(root, profile)
        out.extend(self._run_python_frameworks(root, files))
        out.extend(self._run_js(root, profile))
        return out

    def _run_fastapi(
        self, root: Path, profile: StackProfile
    ) -> tuple[list[Finding], list[tuple[Path, str]]]:
        # CLAUDE.md rule 4: the pragma and same-file-signal skips below gate only where a finding
        # may be ANCHORED. `files` keeps every product file, so a pragma'd `main.py` still
        # contributes the rate limiting it wires. A test or example app is no coverage source (its
        # wiring never runs in front of the product's routes), so it is not read at all.
        files: list[tuple[Path, str]] = []
        found: list[tuple[Path, str, list[tuple[str | None, Finding]]]] = []
        seen: set[Path] = set()
        for d in python_scan_dirs(root, profile):
            for f in iter_files(d, (".py",)):
                if f in seen:
                    continue
                seen.add(f)
                r = rel(root, f)
                if is_nonproduct_path(r, profile.archive_segments):
                    continue
                text = read(f)
                files.append((f, text))
                if pragma_present(_PRAGMA, text, dialect="python"):
                    continue
                # Matched against CODE only: a comment or string literal that merely says
                # "throttle" must not silence the file (the import / decorator / Depends is code).
                if _RATE_LIMIT_SIGNAL.search(router_code_view(text, filename=f)):
                    continue
                hits = self._scan(root, f, r, text)
                if hits:
                    found.append((f, text, hits))
        if not found:
            return [], files
        # Pass 1 runs only once pass 2 has a candidate, so a repo with nothing to report never pays
        # for it (#771). Rate limiting wired in another file covers a route just as a same-file
        # signal does (#472): a rate-limited router mount, or slowapi global limits or an app-level
        # dependency in the route's scope.
        wiring = rate_limit_wiring(root, files)
        out: list[Finding] = []
        for f, text, hits in found:
            covered = rate_limited_routes(root, f, text, wiring)
            if covered.whole_file:
                continue
            out.extend(finding for receiver, finding in hits if receiver not in covered.routers)
        return out, files

    def _scan(self, root: Path, f: Path, r: str, text: str) -> list[tuple[str | None, Finding]]:
        """Each auth-sensitive route in `text`, with the router it is registered on."""
        out: list[tuple[str | None, Finding]] = []
        lines = text.splitlines()
        for i, line in enumerate(lines):
            m = _ROUTE_DECORATOR_WITH_PATH.search(line)
            if not m:
                continue
            sensitive = _is_sensitive_path(m.group(1))
            if not sensitive:
                for j in range(i + 1, min(i + 1 + _LOOKAHEAD_LINES, len(lines))):
                    dm = _DEF_NAME.search(lines[j])
                    if dm:
                        sensitive = bool(_SENSITIVE_KEYWORD.search(dm.group(1)))
                        break
            if not sensitive:
                continue
            finding = Finding(
                check_id=self.id,
                severity="medium",
                title=self.title,
                location=f"{r}:{i + 1}",
                message=(
                    "This route looks auth-sensitive (login, registration, password "
                    "reset, or a token-issuing path) but the file contains no recognized "
                    "rate-limiting signal (slowapi, fastapi-limiter, @limiter.limit, "
                    "RateLimiter). Without rate limiting, a single caller can brute-force "
                    "credentials, exhaust invite/token quotas, or flood downstream "
                    "email/SMS providers used for verification."
                ),
                remediation=(
                    "Apply per-IP or per-account rate limiting to every auth-sensitive "
                    "endpoint. With slowapi: add @limiter.limit('5/minute') to the route "
                    "and register SlowAPIMiddleware. With fastapi-limiter: use "
                    "Depends(RateLimiter(times=5, seconds=60)). If rate limiting is "
                    "enforced at the proxy/gateway layer, suppress with "
                    "`# security: allow-unrated-auth-endpoint`."
                ),
                rule="auth-rate-limit-absent/no-rate-limit",
                standards=list(_STANDARDS),
            )
            out.append((route_receiver(line), finding))
        return out

    # --- Flask and Django: repo-wide "no limiter anywhere" -----------------------------------------
    def _run_python_frameworks(self, root: Path, files: list[tuple[Path, str]]) -> list[Finding]:
        flask_hits: list[Finding] = []
        django_hits: list[Finding] = []
        for f, text in files:
            if pragma_present(_PRAGMA, text, dialect="python"):
                continue
            r = rel(root, f)
            if "flask" in text.lower():
                flask_hits.extend(self._scan_flask(f, r, text))
            if "urlpatterns" in text or "url_path" in text:
                django_hits.extend(self._scan_django(f, r, text))
        if not flask_hits and not django_hits:
            return []
        flask_signal = django_signal = False
        for f, text in files:
            code = router_code_view(text, filename=f)
            if _RATE_LIMIT_SIGNAL.search(code) or _FLASK_SIGNAL.search(code):
                flask_signal = True
            if _RATE_LIMIT_SIGNAL.search(code) or _DJANGO_SIGNAL.search(
                router_resolver_view(text, filename=f)
            ):
                django_signal = True
            if flask_signal and django_signal:
                break
        return ([] if flask_signal else flask_hits) + ([] if django_signal else django_hits)

    def _scan_flask(self, f: Path, r: str, text: str) -> list[Finding]:
        if not _FLASK_IMPORT.search(router_code_view(text, filename=f)):
            return []
        out: list[Finding] = []
        lines = router_resolver_view(text, filename=f).splitlines()
        for i, line in enumerate(lines):
            m = _FLASK_ROUTE.search(line)
            if not m:
                continue
            sensitive = _is_sensitive_path(m.group(1))
            if not sensitive:
                for j in range(i + 1, min(i + 1 + _LOOKAHEAD_LINES, len(lines))):
                    dm = _DEF_NAME.search(lines[j])
                    if dm:
                        sensitive = bool(_SENSITIVE_KEYWORD.search(dm.group(1)))
                        break
            if sensitive:
                out.append(self._framework_finding(
                    r, i + 1, "flask-no-limiter",
                    "the Flask-Limiter extension, flask-ratelimiter or a reverse-proxy limit",
                ))
        return out

    def _scan_django(self, f: Path, r: str, text: str) -> list[Finding]:
        view = router_resolver_view(text, filename=f)
        out: list[Finding] = []
        seen: set[int] = set()
        pattern = _DJANGO_URL if "urlpatterns" in view else None
        for rx in (pattern, _DRF_ACTION_PATH):
            if rx is None:
                continue
            for m in rx.finditer(view):
                line = view.count("\n", 0, m.start()) + 1
                if line in seen or not _is_sensitive_path(m.group(1)):
                    continue
                seen.add(line)
                out.append(self._framework_finding(
                    r, line, "django-no-throttle",
                    "DRF throttling (`DEFAULT_THROTTLE_CLASSES` or `throttle_classes`), "
                    "django-ratelimit, django-axes or a reverse-proxy limit",
                ))
        return out

    # --- Express and Nest: repo-wide "no limiter anywhere" -----------------------------------------
    def _run_js(self, root: Path, profile: StackProfile) -> list[Finding]:
        hits: list[Finding] = []
        signal = False
        for f in iter_files(root, _JS_SUFFIXES):
            r = rel(root, f)
            if is_nonproduct_path(r, profile.archive_segments):
                continue
            text = read(f)
            if not signal and _JS_SIGNAL.search(strip_js_comments(text, strip_strings=True)):
                signal = True
            if pragma_present(_PRAGMA, text, dialect="js"):
                continue
            hits.extend(self._scan_js(r, text))
        return [] if signal else hits

    def _scan_js(self, r: str, text: str) -> list[Finding]:
        lowered = text.lower()
        express = "express" in lowered
        nest = "@nestjs" in lowered
        if not (express or nest):
            return []
        code = strip_js_comments(text)
        mask = strip_js_comments(text, strip_strings=True, keep_substitutions=True)
        out: list[Finding] = []

        def line_of(offset: int) -> int:
            return code.count("\n", 0, offset) + 1

        if express and _EXPRESS_IMPORT.search(code):
            names = set(_EXPRESS_RECEIVER.findall(code))
            if names:
                for m in js_code_matches(_EXPRESS_ROUTE, code, mask, anchor=lambda mm: mm.start()):
                    if m.group(1) in names and _is_sensitive_path(m.group(3)):
                        out.append(self._framework_finding(
                            r, line_of(m.start()), "express-no-limiter",
                            "`express-rate-limit`, `rate-limiter-flexible` or `express-slow-down`, "
                            "or a reverse-proxy limit",
                        ))
        if nest and _NEST_IMPORT.search(code):
            prefix = ""
            cm = _NEST_CONTROLLER.search(code)
            if cm and cm.group(1):
                prefix = cm.group(1)
            code_lines = code.splitlines()
            mask_lines = mask.splitlines()
            for m in js_code_matches(_NEST_ROUTE, code, mask, anchor=lambda mm: mm.start()):
                path = f"{prefix}/{m.group(1) or ''}"
                sensitive = _is_sensitive_path(path) or _nest_handler_is_sensitive(
                    code_lines, mask_lines, line_of(m.start())
                )
                if sensitive:
                    out.append(self._framework_finding(
                        r, line_of(m.start()), "nest-no-throttler",
                        "`@nestjs/throttler` (`ThrottlerModule`, `ThrottlerGuard`, `@Throttle`) "
                        "or a reverse-proxy limit",
                    ))
        return out

    def _framework_finding(self, r: str, line: int, rule: str, remedy: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity="medium",
            title=self.title,
            location=f"{r}:{line}",
            message=(
                "This route looks auth-sensitive (login, registration, password reset, "
                "recovery, one-time code or a token-issuing path) and no rate limiter is wired "
                "anywhere in this codebase's product code. Without one, a single caller can "
                "brute-force credentials or codes, or flood the email/SMS provider behind "
                "verification."
            ),
            remediation=(
                f"Add per-IP or per-account rate limiting to auth-sensitive endpoints: {remedy}. "
                "If it is enforced at the proxy/gateway layer, suppress with "
                "`# security: allow-unrated-auth-endpoint` (`//` in JS/TS)."
            ),
            rule=f"{self.id}/{rule}",
            standards=list(_STANDARDS),
        )
