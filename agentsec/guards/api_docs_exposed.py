"""Guard: interactive API docs / schema exposed in production (checklist §6a).

**FastAPI.** FastAPI enables /docs (Swagger UI), /redoc and /openapi.json by default on every app
instance. In production these expose the full API schema and an interactive "try it out" console to
anyone with the URL. The fix is to pass openapi_url=None, which disables all three at once, or to set
the arguments only when DEBUG/dev mode is active.

* `unconditional-docs-route` (medium): a `FastAPI()` constructor with no `docs_url=` setting at all,
  not inside a conditional env guard. `openapi_url=None` on its own turns every docs route off, so it
  stays silent. An explicit `docs_url="/docs"` is a deliberate choice and is NOT reported.
* `fastapi-redoc-or-openapi-served` (medium): `docs_url=None` was set but `redoc_url=None` /
  `openapi_url=None` was not, so /redoc (and /openapi.json) are still served.
* `fastapi-schema-still-served` (low, surfacing): docs and redoc are both turned off but the OpenAPI
  schema is not (`openapi_url` unset or a literal path), so /openapi.json is still served. Silent with
  `openapi_url=None` or an env-conditional `openapi_url`.

**Other stacks** (each rule is gated on its own stack feature):

* `swagger-ui-express-mounted` (medium, `express`): `swagger-ui-express` (`serve` / `setup`) mounted
  with no env/flag condition around it and no auth middleware in the same `use(...)` call.
* `nest-swagger-setup-unguarded` (medium, `nestjs`): `SwaggerModule.setup(` with no env/flag condition.
* `springdoc-enabled-in-prod` (low, `spring`, surfacing): a springdoc / springfox dependency and no
  `springdoc.api-docs.enabled=false` / `springdoc.swagger-ui.enabled=false` in `application.*` or a
  prod profile. The guard cannot see Spring Security rules, so an authenticated /v3/api-docs is still
  reported; it is a prompt to confirm, not proof.
* `static-openapi-spec-in-web-root` (low, surfacing, any gated stack): an `openapi.*` / `swagger.*`
  spec file under `public/`, `static/` or `wwwroot/`, which the web server hands out as-is.

Every check is static and lexical: auth applied app-wide or in another file is not visible, so the
suppression is the inline pragma, on the line of the finding (the first line of a build or spec file
for the file-level rules, which have no per-line anchor):

    app = FastAPI()  # security: allow-api-docs
    app.use('/docs', swaggerUi.serve, swaggerUi.setup(spec));  // security: allow-api-docs
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    comment_dialect_for,
    is_nonproduct_path,
    iter_files,
    iter_files_named,
    js_code_matches,
    matching_close_paren,
    pragma_line_set,
    pragma_present,
    python_scan_dirs,
    read,
    rel,
    split_call_args,
    strip_hash_comments,
    strip_js_comments,
    strip_python_strings,
)

_FASTAPI_CALL = re.compile(r"\bFastAPI\s*\(")
_DOCS_URL_SET = re.compile(r"\bdocs_url\s*=")
# `docs_url=None` as the WHOLE value: a `None if not DEBUG else "/docs"` conditional is not a disable.
_DOCS_URL_NONE = re.compile(r"\bdocs_url\s*=\s*None\s*(?=[,)])")
# Any explicit redoc_url is a deliberate choice, like an explicit docs_url="/docs" (left alone).
_REDOC_URL_SET = re.compile(r"\bredoc_url\s*=")
# openapi_url=None disables /docs, /redoc AND /openapi.json; the prefix form also covers the
# `None if not DEBUG else "/openapi.json"` conditional, which is a deliberate env switch.
_OPENAPI_URL_NONE = re.compile(r"\bopenapi_url\s*=\s*None\b")
# Docs and redoc both switched off as the WHOLE value (a conditional is not a disable), and any
# openapi_url that is present, or one that is a literal path (the schema stays served at that path).
_REDOC_URL_NONE = re.compile(r"\bredoc_url\s*=\s*None\s*(?=[,)])")
_OPENAPI_URL_SET = re.compile(r"\bopenapi_url\s*=")
# A literal path is ONE quoted string as the whole value, ended by `,` or `)` (a trailing `#` comment
# allowed). `'/openapi.json' if DEBUG else None` is an env switch like the None-first spelling and is
# not a literal (#1246 review M1); a concatenation or an f-string is not one either, so both stay
# silent, the same as a settings attribute.
_OPENAPI_URL_LITERAL = re.compile(
    r"""\bopenapi_url\s*=\s*(?:'[^'\n]*'|"[^"\n]*")\s*(?:#[^\n]*\n\s*){0,8}[,)]"""
)
# An env-conditional guarding the constructor. Matches the bare env keyword AND the common
# `is_production` / `is_prod` / `is_dev` predicate idiom — `\bproduction\b` alone misses
# `is_production` (the `_` before `p` is a word char, so there's no boundary).
_ENV_GUARD = re.compile(
    r"\bif\b.+(?:"
    r"\b(?:DEBUG|PROD|PRODUCTION|ENV|ENVIRONMENT|TESTING|STAGING|DEV)\b"
    r"|\bis_(?:prod|production|dev|development|test|testing|staging|local)\b"
    r")",
    re.I,
)
_PRAGMA = re.compile(r"#\s*security:\s*allow-api-docs")
# The same pragma in any comment syntax (`//` in JS and Java, `#` in YAML), read through the file's own
# comment view; the `#`-only `_PRAGMA` above stays as the FastAPI constructor's.
_PRAGMA_ANY = re.compile(r"security:\s*allow-api-docs")

_WINDOW = 15   # lines after FastAPI( to look for docs_url=
_CONTEXT = 5   # lines before FastAPI( to look for env guard

_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
_SWAGGER_UI_MODULE = "swagger-ui-express"
_NEST_SWAGGER_CALL = re.compile(r"\bSwaggerModule\s*\.\s*setup\s*\(")
_USE_CALL = re.compile(r"\.\s*(?:use|get|all)\s*\(")
_SWAGGER_BIND = (
    re.compile(r"""\b([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]swagger-ui-express['"]\s*\)"""),
    re.compile(
        r"""\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s*(?:,\s*\{[^}]*\}\s*)?"""
        r"""from\s*['"]swagger-ui-express['"]"""
    ),
)
_SWAGGER_NAMED = (
    re.compile(r"""\bimport\s*(?:[\w$]+\s*,\s*)?\{([^}]*)\}\s*from\s*['"]swagger-ui-express['"]"""),
    re.compile(r"""\{([^}]*)\}\s*=\s*require\s*\(\s*['"]swagger-ui-express['"]\s*\)"""),
)
_SWAGGER_MEMBERS = frozenset({"serve", "serveFiles", "serveWithOptions", "setup"})
_MEMBER_USE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\.\s*(?:serve|serveFiles|serveWithOptions|setup)\b")
_BARE_IDENT = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*")
_STRING_ARG = re.compile(r"""\s*['"`]""")
# Another middleware in the same use(...) call that reads as an auth gate.
_AUTH_ARG = re.compile(
    r"\w*(?:auth|passport|jwt|login|protect|guard|apikey|api_key|bearer|admin|session)\w*"
    r"|\b(?:req|request)\.(?:user|session)\b|\bstatus\s*\(\s*40[13]\s*\)",
    re.I,
)
# An env / flag condition. The polarity is decided separately in `_protects`.
_ENV_COND = re.compile(
    r"\b(?:NODE_ENV|APP_ENV|ENVIRONMENT|__DEV__"
    r"|is(?:Prod|Production|Live|Dev|Development|Local|Staging|Test|Testing)\w*"
    r"|(?:enable|disable|show|expose|allow)\w*(?:docs|swagger|openapi)\w*"
    r"|\w*(?:docs|swagger|openapi)\w*(?:enabled|disabled))\b"
    r"|process\.env(?:\.|\[\s*['\"])\w*(?:ENV|DOCS|SWAGGER|OPENAPI|ENABLE|DISABLE|DEBUG|DEV|PROD|STAGE|MODE)"
    r"|import\.meta\.env",
    re.I,
)
# Conditions that make the docs reachable IN production: they are not a guard.
_PROD_CMP = re.compile(
    r"(?:NODE_ENV|APP_ENV|ENVIRONMENT|\benv\b)[\s\]'\")]{0,6}===?\s*['\"](?:prod|production|live)['\"]"
    r"|['\"](?:prod|production|live)['\"]\s*===?\s*[\w$.\[\]'\"]*(?:NODE_ENV|APP_ENV|ENVIRONMENT|\benv\b)",
    re.I,
)
_NOT_NONPROD_CMP = re.compile(
    r"(?:NODE_ENV|APP_ENV|ENVIRONMENT|\benv\b)[\s\]'\")]{0,6}!==?\s*['\"](?:dev|development|local|test|testing|staging)['\"]",
    re.I,
)
_PROD_PRED = re.compile(r"\bis(?:Prod|Production|Live)\w*")
_NEG_PROD_PRED = re.compile(r"!\s*(?:[\w$]+\.)*is(?:Prod|Production|Live)\w*")
_EARLY_RETURN = re.compile(r"\bif\s*\(([^)]{0,200})\)\s*(?:\{\s*)?return\b")
_IF_HEAD = re.compile(r"\s*(?:else\s+)?if\b")
_ELSE_HEAD = re.compile(r"\s*else\s*$")
_BREAKS = ";{}"
_MAX_BACK = 30000

_POM_COMMENT = re.compile(r"<!--.*?-->", re.S)
_POM_DEPMGMT = re.compile(r"<dependencyManagement>.*?</dependencyManagement>", re.S)
_POM_DEP = re.compile(r"<dependency>(.*?)</dependency>", re.S)
_POM_ARTIFACT = re.compile(r"<artifactId>\s*((?:springdoc-openapi|springfox)[\w.-]*)\s*</artifactId>")
_POM_TEST_SCOPE = re.compile(r"<scope>\s*test\s*</scope>")
_GRADLE_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_GRADLE_LINE_COMMENT = re.compile(r"(?m)(?:^|(?<=\s))//.*$")
_GRADLE_DEP = re.compile(r"org\.springdoc:springdoc-openapi|io\.springfox:springfox|libs\.(?:springdoc|springfox)")
_GRADLE_CONFIG = re.compile(r"\s*([A-Za-z_]\w*)")
_NOT_A_RUNTIME_ARTIFACT = re.compile(r"-(?:bom|plugin|dependencies)\b|platform\s*\(")
_SPRING_CONFIG_NAME = re.compile(
    r"(?:application|bootstrap)(?:-(?:prod|production|live|release)[\w.-]*)?\.(?:properties|ya?ml)"
)
_SPRING_CONFIG_GLOBS = (
    "application*.properties", "application*.yml", "application*.yaml",
    "bootstrap*.properties", "bootstrap*.yml", "bootstrap*.yaml",
)
_SPRING_DISABLE_KEYS = frozenset({
    "springdoc.api-docs.enabled", "springdoc.swagger-ui.enabled", "springfox.documentation.enabled",
})
_PROPS_KV = re.compile(r"^\s*([\w.-]+)\s*[=:]\s*(.*?)\s*$")
_YAML_KV = re.compile(r"""^(\s*)([\w.\-"']+)\s*:\s*(.*?)\s*$""")
_DEFAULT_TRUE_PLACEHOLDER = re.compile(r":\s*true\s*\}", re.I)

_SPEC_NAMES = (
    "openapi.json", "openapi.yaml", "openapi.yml", "swagger.json", "swagger.yaml", "swagger.yml",
)
_WEB_ROOT_SEGMENTS = frozenset({"public", "static", "wwwroot"})
_SPEC_MARKER = re.compile(r"""(?m)(?:^|[{,])[^\S\n]*["']?(?:openapi|swagger)["']?\s*:\s*["']?[23]""")


def _call_paren(m: re.Match[str]) -> int:
    """The anchor of a call match: its opening paren, never the member name before it."""
    return m.end() - 1


def _blank_keep_newlines(m: re.Match[str]) -> str:
    return "".join(c if c == "\n" else " " for c in m.group())


# --- the express / nest "is it guarded" reading ---------------------------------------------------
def _protects(cond: str) -> bool | None:
    """Does this `if (...)` / ternary condition keep the docs out of production? `None` = not an env
    or flag condition at all; `False` = an env condition that turns them ON in production
    (`NODE_ENV === 'production'`, `isProd`); `True` = anything else env-shaped (`!== 'production'`,
    `isDev`, an `ENABLE_DOCS` flag)."""
    if _ENV_COND.search(cond) is None:
        return None
    if _PROD_CMP.search(cond) or _NOT_NONPROD_CMP.search(cond):
        return False
    if _NEG_PROD_PRED.search(cond):
        return True
    return _PROD_PRED.search(cond) is None


def _head_start(mask: str, idx: int) -> int:
    """Index just after the nearest `;`, `{` or `}` before `idx`: where its statement begins."""
    lo = max(0, idx - 600)
    j = idx
    while j > lo and mask[j - 1] not in _BREAKS:
        j -= 1
    return j


def _matching_open(mask: str, close_idx: int) -> int | None:
    depth = 0
    i = close_idx
    stop = max(0, close_idx - _MAX_BACK)
    while i >= stop:
        c = mask[i]
        if c == "}":
            depth += 1
        elif c == "{":
            depth -= 1
            if depth == 0:
                return i
        i -= 1
    return None


def _guarded(code: str, mask: str, pos: int) -> bool:
    """True if the call at `pos` sits under an env/flag condition that keeps it out of production.

    Reads, in order: the statement the call starts (`cond && app.use(...)`, `if (cond) app.use(...)`),
    every enclosing `if` / `else` block (`else` is read as the inverse of the `if` before it), and an
    earlier `if (<prod condition>) return;` in the same stretch. Lexical only: a mount inside a helper
    that another file calls under a condition is not seen."""
    if _protects(code[_head_start(mask, pos) : pos]):
        return True
    depth = 0
    i = pos
    stop = max(0, pos - _MAX_BACK)
    while i > stop:
        i -= 1
        c = mask[i]
        if c == "}":
            depth += 1
        elif c == "{":
            if depth:
                depth -= 1
                continue
            j = _head_start(mask, i)
            head = code[j:i]
            if _IF_HEAD.match(head):
                if _protects(head):
                    return True
            elif _ELSE_HEAD.match(head) and j > 0 and mask[j - 1] == "}":
                o = _matching_open(mask, j - 1)
                if o is not None:
                    prev = code[_head_start(mask, o) : o]
                    if _IF_HEAD.match(prev) and _protects(prev) is False:
                        return True
    return any(
        _protects(m.group(1)) is False for m in _EARLY_RETURN.finditer(code, max(0, pos - 2000), pos)
    )


def _swagger_bindings(code: str) -> tuple[set[str], set[str]]:
    """`(default/namespace aliases, locally named members)` of the `swagger-ui-express` import."""
    aliases: set[str] = set()
    named: set[str] = set()
    for pat in _SWAGGER_BIND:
        aliases.update(m.group(1) for m in pat.finditer(code))
    for pat in _SWAGGER_NAMED:
        for m in pat.finditer(code):
            for part in m.group(1).split(","):
                bits = re.split(r"\s+as\s+|\s*:\s*", part.strip())
                if bits and bits[0] in _SWAGGER_MEMBERS:
                    named.add(bits[-1].strip())
    return aliases, named


def _mounts_swagger(arg: str, aliases: set[str], named: set[str]) -> bool:
    if any(m.group(1) in aliases for m in _MEMBER_USE.finditer(arg)):
        return True
    return any(t in named for t in _BARE_IDENT.findall(arg))


class ApiDocsExposedGuard(Guard):
    id = "api-docs-exposed"
    title = "API docs exposed in production"
    area = "Web setup"
    # The two proven-by-the-code rules stay ordinary findings; these flag a configuration to confirm
    # by hand (the guard cannot see Spring Security rules, or what serves a static file).
    surfacing_rule_prefixes = (
        "api-docs-exposed/fastapi-schema-still-served",
        "api-docs-exposed/springdoc-enabled-in-prod",
        "api-docs-exposed/static-openapi-spec-in-web-root",
    )

    # Canary plant: `expects` covers the FastAPI rule, planted across the canary's seven shared plant
    # files (`app.py`, `debug_endpoints.py`, `error_handler.py`, `error_handler_json.py`, `session_app.py`,
    # `static_mount.py`, `webhooks_github.py`), each of which more than one guard trips at once, so those
    # files stay in `canary.py`'s base owned by no guard (the ownership rule is documented on
    # `xxe_safe.py`). The Express rule has its own file: `swagger_ui_express_mount.js` mounts
    # `swaggerUi.serve` / `swaggerUi.setup` with no env condition and no auth middleware (the canary's
    # root package.json declares `express`, which turns the `express` feature on). The canary is
    # guard-granular; the Nest, Spring and static-spec rules are covered by literal-path unit tests.
    canary_plant = CanaryPlant(
        files={
            "swagger_ui_express_mount.js": (
                "const express = require('express');\n"
                "const swaggerUi = require('swagger-ui-express');\n"
                "const app = express();\n"
                "app.use('/api-docs', swaggerUi.serve, swaggerUi.setup({}));\n"
            ),
        },
        expects=frozenset({
            "api-docs-exposed/unconditional-docs-route",
            "api-docs-exposed/swagger-ui-express-mounted",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:
        return bool({"fastapi", "express", "nestjs", "spring"} & profile.features)

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        if "fastapi" in profile.features:
            out.extend(self._fastapi(root, profile))
        if {"express", "nestjs"} & profile.features:
            out.extend(self._js(root, profile))
        if "spring" in profile.features:
            out.extend(self._spring(root, profile))
        if self.applies(profile):
            out.extend(self._static_specs(root, profile))
        return out

    # --- FastAPI --------------------------------------------------------------------------------
    def _fastapi(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        seen: set[Path] = set()
        for d in python_scan_dirs(root, profile):
            for f in iter_files(d, (".py",)):
                if f in seen:
                    continue
                seen.add(f)
                if is_nonproduct_path(rel(root, f), profile.archive_segments):
                    continue  # a test/example app isn't a production docs exposure
                # Blank triple-quoted docstring CONTENT so a constructor EXAMPLE in a docstring
                # doesn't self-match (issue #424).
                raw = read(f)
                text = strip_python_strings(raw, filename=f)
                if not _FASTAPI_CALL.search(text):
                    continue
                lines = text.splitlines()
                # The pragma counts only as a real comment on the constructor's line, never quoted
                # in a string there (#1040), numbered on the text walked below (a form feed in a
                # docstring shifts the raw count, #1132).
                pragmas = pragma_line_set(_PRAGMA, text, dialect="python")
                for i, line in enumerate(lines):
                    call = _FASTAPI_CALL.search(line)
                    if call is None:
                        continue
                    # Skip a `#`-commented-out constructor line and an inline pragma (#424).
                    if line.lstrip().startswith("#") or i + 1 in pragmas:
                        continue
                    # Look at the preceding lines for an env guard.
                    pre = lines[max(0, i - _CONTEXT) : i]
                    if any(_ENV_GUARD.search(pl) for pl in pre):
                        continue
                    # Look at the constructor window for docs_url= setting.
                    window_text = "\n".join(lines[i : i + _WINDOW])
                    # The constructor's own arguments (the window starts on this line, so the `(` sits
                    # at the same offset); an unclosed call falls back to the whole window.
                    close = matching_close_paren(window_text, call.end() - 1, python=True)
                    args = window_text if close is None else window_text[call.end() - 1 : close + 1]
                    if _DOCS_URL_SET.search(window_text):
                        # docs_url=None alone leaves /redoc and /openapi.json served. Any other
                        # docs_url (an explicit path) is a deliberate choice and is left alone.
                        if (
                            _DOCS_URL_NONE.search(args)
                            and _REDOC_URL_NONE.search(args)
                            and (not _OPENAPI_URL_SET.search(args) or _OPENAPI_URL_LITERAL.search(args))
                        ):
                            out.append(self._schema_finding(root, f, i + 1))
                        elif (
                            _DOCS_URL_NONE.search(args)
                            and not _REDOC_URL_SET.search(args)
                            and not _OPENAPI_URL_NONE.search(args)
                        ):
                            out.append(self._redoc_finding(root, f, i + 1))
                        continue
                    # openapi_url=None disables /docs, /redoc and the schema: nothing is exposed.
                    if _OPENAPI_URL_NONE.search(args):
                        continue
                    out.append(
                        Finding(
                            check_id=self.id,
                            severity="medium",
                            title="FastAPI interactive docs enabled unconditionally",
                            location=f"{rel(root, f)}:{i + 1}",
                            message=(
                                "FastAPI() at this location has no docs_url= setting. "
                                "The default /docs and /redoc routes expose the full API schema "
                                "and a live 'try it out' console to anyone in production."
                            ),
                            remediation=(
                                "Add openapi_url=None to disable /docs, /redoc and the schema together "
                                "in production. "
                                "Or guard the constructor: "
                                "`FastAPI(openapi_url=None if not DEBUG else '/openapi.json')`. "
                                "If exposure is intentional suppress with `# security: allow-api-docs`."
                            ),
                            rule="api-docs-exposed/unconditional-docs-route",
                            standards=["OWASP:A05"],
                        )
                    )
        return out

    def _redoc_finding(self, root: Path, f: Path, line: int) -> Finding:
        return Finding(
            check_id=self.id,
            severity="medium",
            title="FastAPI /redoc and /openapi.json still served",
            location=f"{rel(root, f)}:{line}",
            message=(
                "FastAPI() sets docs_url=None but neither redoc_url=None nor openapi_url=None. "
                "Swagger UI is off, yet /redoc and the full /openapi.json schema are still served "
                "to anyone in production."
            ),
            remediation=(
                "Set openapi_url=None, which disables the schema, /docs and /redoc together; "
                "or gate the arguments on DEBUG. "
                "If exposure is intentional suppress with `# security: allow-api-docs`."
            ),
            rule="api-docs-exposed/fastapi-redoc-or-openapi-served",
            standards=["OWASP:A05", "CWE-200"],
        )

    def _schema_finding(self, root: Path, f: Path, line: int) -> Finding:
        return Finding(
            check_id=self.id,
            severity="low",
            title="FastAPI /openapi.json still served",
            location=f"{rel(root, f)}:{line}",
            message=(
                "FastAPI() turns off docs_url=None and redoc_url=None but not the OpenAPI schema. "
                "Both UIs are gone, yet /openapi.json still describes every route to anyone "
                "in production; confirm that is intended."
            ),
            remediation=(
                "Set openapi_url=None, which disables the schema, /docs and /redoc together; "
                "or gate it on DEBUG. "
                "If exposure is intentional suppress with `# security: allow-api-docs`."
            ),
            rule="api-docs-exposed/fastapi-schema-still-served",
            standards=["OWASP:A05", "CWE-200"],
        )

    # --- Express / NestJS -----------------------------------------------------------------------
    def _js(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        want_express = "express" in profile.features
        want_nest = "nestjs" in profile.features
        for f in iter_files(root, _JS_SUFFIXES):
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            raw = read(f)
            has_express = want_express and _SWAGGER_UI_MODULE in raw
            has_nest = want_nest and "SwaggerModule" in raw
            if not (has_express or has_nest):
                continue
            code = strip_js_comments(raw)
            mask = strip_js_comments(raw, strip_strings=True, keep_substitutions=True)
            pragmas = pragma_line_set(_PRAGMA_ANY, raw, dialect="js")
            if has_express:
                out.extend(self._express_mounts(root, f, code, mask, pragmas))
            if has_nest:
                for m in js_code_matches(_NEST_SWAGGER_CALL, code, mask, anchor=_call_paren):
                    line = code.count("\n", 0, m.start()) + 1
                    if line in pragmas or _guarded(code, mask, m.start()):
                        continue
                    out.append(self._js_finding(root, f, line, "nest-swagger-setup-unguarded"))
        return out

    def _express_mounts(
        self, root: Path, f: Path, code: str, mask: str, pragmas: frozenset[int]
    ) -> list[Finding]:
        aliases, named = _swagger_bindings(code)
        if not aliases and not named:
            return []
        out: list[Finding] = []
        for m in js_code_matches(_USE_CALL, code, mask, anchor=_call_paren):
            args = split_call_args(code, m.end() - 1)
            if not args or not any(_mounts_swagger(a, aliases, named) for a in args):
                continue
            line = code.count("\n", 0, m.start()) + 1
            if line in pragmas:
                continue
            # Another middleware beside the swagger handlers and the path (an auth gate) protects it.
            others = [
                a for k, a in enumerate(args)
                if not _mounts_swagger(a, aliases, named) and not (k == 0 and _STRING_ARG.match(a))
            ]
            if any(_AUTH_ARG.search(a) for a in others):
                continue
            if _guarded(code, mask, m.start()):
                continue
            out.append(self._js_finding(root, f, line, "swagger-ui-express-mounted"))
        return out

    def _js_finding(self, root: Path, f: Path, line: int, slug: str) -> Finding:
        if slug == "swagger-ui-express-mounted":
            title = "swagger-ui-express mounted without a production guard"
            message = (
                "swagger-ui-express is mounted here with no env or flag condition around it and no auth "
                "middleware in the same call. Swagger UI and the OpenAPI document behind it list every "
                "route and parameter, and let anyone who can reach the path call the API from the "
                "browser. This is a lexical check: auth applied to the whole app or router elsewhere, "
                "or a condition in the file that calls this one, is not visible to it."
            )
            remediation = (
                "Mount it only outside production: `if (process.env.NODE_ENV !== 'production') { "
                "app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(spec)); }`, behind an "
                "ENABLE_DOCS style flag, or put an auth middleware in the same use(...) call. "
                "If exposure is intentional suppress with `// security: allow-api-docs`."
            )
        else:
            title = "NestJS SwaggerModule.setup without a production guard"
            message = (
                "SwaggerModule.setup() is called here with no env or flag condition around it. It "
                "serves the Swagger UI and the OpenAPI JSON for every controller on this app. This is "
                "a lexical check: a condition in the caller of this helper, or an auth guard applied "
                "to the docs path, is not visible to it."
            )
            remediation = (
                "Call it only outside production: `if (process.env.NODE_ENV !== 'production') { "
                "SwaggerModule.setup('api', app, document); }`, or behind an ENABLE_DOCS style flag. "
                "If exposure is intentional suppress with `// security: allow-api-docs`."
            )
        return Finding(
            check_id=self.id,
            severity="medium",
            title=title,
            location=f"{rel(root, f)}:{line}",
            message=message,
            remediation=remediation,
            rule=f"api-docs-exposed/{slug}",
            standards=["OWASP:A05", "CWE-200"],
        )

    # --- Spring ---------------------------------------------------------------------------------
    def _spring(self, root: Path, profile: StackProfile) -> list[Finding]:
        manifests: list[tuple[Path, int]] = []
        for f in iter_files_named(root, "pom.xml", "build.gradle", "build.gradle.kts"):
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            raw = read(f)
            if "springdoc" not in raw and "springfox" not in raw:
                continue
            if pragma_present(_PRAGMA_ANY, raw, dialect=comment_dialect_for(f)):
                continue
            line = _springdoc_dependency_line(f.name, raw)
            if line:
                manifests.append((f, line))
        if not manifests or self._springdoc_disabled(root, profile):
            return []
        return [
            Finding(
                check_id=self.id,
                severity="low",
                title="springdoc/springfox API docs not disabled for production",
                location=f"{rel(root, f)}:{line}",
                message=(
                    "A springdoc-openapi or springfox dependency is declared here and no "
                    "`springdoc.api-docs.enabled=false` / `springdoc.swagger-ui.enabled=false` (or "
                    "`springfox.documentation.enabled=false`) appears in application.* or a prod "
                    "profile. /v3/api-docs and /swagger-ui.html are then served in production. This "
                    "guard cannot see Spring Security rules, so an already-authenticated docs path "
                    "is still reported: treat it as a prompt to confirm, not proof of exposure."
                ),
                remediation=(
                    "Set `springdoc.api-docs.enabled=false` and `springdoc.swagger-ui.enabled=false` in "
                    "application-prod.* (or behind a flag), or require authentication on /v3/api-docs/** "
                    "and /swagger-ui/** in the security config. If exposure is intentional suppress "
                    "with a `security: allow-api-docs` comment in this build file."
                ),
                rule="api-docs-exposed/springdoc-enabled-in-prod",
                standards=["OWASP:A05", "CWE-200"],
            )
            for f, line in manifests
        ]

    def _springdoc_disabled(self, root: Path, profile: StackProfile) -> bool:
        """True if any default or prod-profile Spring config turns the docs off (or gates them on a
        placeholder). Repo-wide on purpose: a module-by-module match would report a multi-module build
        whose config lives in a sibling module."""
        for f in iter_files_named(root, *_SPRING_CONFIG_GLOBS):
            if _SPRING_CONFIG_NAME.fullmatch(f.name.lower()) is None:
                continue
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            text = read(f)
            pairs = _props_pairs(text) if f.name.lower().endswith(".properties") else _yaml_pairs(text)
            if any(k in _SPRING_DISABLE_KEYS and _is_off(v) for k, v in pairs):
                return True
        return False

    # --- a spec file served as a static asset ---------------------------------------------------
    def _static_specs(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files_named(root, *_SPEC_NAMES):
            r = rel(root, f)
            norm = r.replace("\\", "/")
            if not _WEB_ROOT_SEGMENTS & set(norm.split("/")[:-1]):
                continue
            if is_nonproduct_path(r, profile.archive_segments):
                continue
            raw = read(f)
            if _SPEC_MARKER.search(raw) is None:
                continue  # a file that merely shares the name, not an OpenAPI/Swagger document
            if pragma_present(_PRAGMA_ANY, raw, dialect=comment_dialect_for(f)):
                continue
            out.append(
                Finding(
                    check_id=self.id,
                    severity="low",
                    title="OpenAPI spec file in a web root",
                    location=f"{r}:1",
                    message=(
                        f"{f.name} sits under a static web root, so the web server hands the whole API "
                        "description to anyone who requests it. The guard cannot see what the server "
                        "does with that directory (an auth layer or a deploy step that excludes the "
                        "file), so this is a prompt to confirm."
                    ),
                    remediation=(
                        "Keep the spec out of public/, static/ and wwwroot/ (serve it from an "
                        "authenticated route, or generate it in CI), or confirm it is meant to be "
                        "public. For a YAML spec, suppress with a `# security: allow-api-docs` comment; "
                        "a JSON file takes no comment, so record the decision in the exceptions file."
                    ),
                    rule="api-docs-exposed/static-openapi-spec-in-web-root",
                    standards=["OWASP:A05", "CWE-200"],
                )
            )
        return out


# --- Spring config + build-file reading -----------------------------------------------------------
def _is_off(value: str) -> bool:
    v = value.strip().strip("\"'")
    if v.lower() == "false":
        return True
    # A placeholder is a deliberate runtime switch unless its default is `true`.
    return "${" in v and _DEFAULT_TRUE_PLACEHOLDER.search(v) is None


def _props_pairs(text: str) -> Iterator[tuple[str, str]]:
    for line in strip_hash_comments(text).splitlines():
        if line.lstrip().startswith("!"):
            continue
        m = _PROPS_KV.match(line)
        if m:
            yield m.group(1), m.group(2)


def _yaml_pairs(text: str) -> Iterator[tuple[str, str]]:
    """`(dotted.key.path, value)` for each scalar line of a YAML config, by indentation. A key written
    dotted (`springdoc.api-docs.enabled: false`) and the nested form give the same path."""
    stack: list[tuple[int, str]] = []
    for line in strip_hash_comments(text).splitlines():
        if line.startswith("---"):
            stack.clear()
            continue
        m = _YAML_KV.match(line)
        if m is None:
            continue
        indent, key, value = len(m.group(1)), m.group(2).strip("\"'"), m.group(3)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if value == "":
            stack.append((indent, key))
        else:
            yield ".".join([k for _, k in stack] + [key]), value


def _springdoc_dependency_line(name: str, raw: str) -> int:
    """1-based line of the first runtime springdoc/springfox dependency in a pom or Gradle file, or 0.
    Comments are blanked (layout kept); a test-scoped dependency, a BOM and a build plugin do not count."""
    if name == "pom.xml":
        code = _POM_COMMENT.sub(_blank_keep_newlines, raw)
        code = _POM_DEPMGMT.sub(_blank_keep_newlines, code)
        for dep in _POM_DEP.finditer(code):
            art = _POM_ARTIFACT.search(dep.group(1))
            if art is None or _NOT_A_RUNTIME_ARTIFACT.search(art.group(1)):
                continue
            if _POM_TEST_SCOPE.search(dep.group(1)):
                continue
            return code.count("\n", 0, dep.start(1) + art.start()) + 1
        return 0
    code = _GRADLE_LINE_COMMENT.sub("", _GRADLE_BLOCK_COMMENT.sub(_blank_keep_newlines, raw))
    for i, line in enumerate(code.splitlines(), start=1):
        if _GRADLE_DEP.search(line) is None or _NOT_A_RUNTIME_ARTIFACT.search(line):
            continue
        cfg = _GRADLE_CONFIG.match(line)
        if cfg and cfg.group(1).lower().startswith("test"):
            continue
        return i
    return 0
