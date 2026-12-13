---
type: Guard
title: "api-docs-exposed"
description: "API docs and schema exposed in production: FastAPI, Express, NestJS, Spring and static spec files."
timestamp: "2026-06-09T23:19:29+08:00"
guard_id: "api-docs-exposed"
checklist_section: ["6a"]
standards: ["OWASP:A05", "CWE-200"]
---

# API docs exposed in production

_Marconi — 2026-06-09_

---

## The threat

Interactive API documentation (Swagger UI, ReDoc) and the machine-readable schema behind it list every
route, parameter and response shape of an API, and the "try it out" console lets anyone who can reach the
path call it from a browser. Left on in production, that gives an attacker a free map of the attack
surface, including internal endpoints the UI never links. OWASP classifies the exposure as **A05,
Security Misconfiguration**; the weakness is **CWE-200**, exposure of sensitive information. The original
FastAPI rule reports A05 only (unchanged, so existing exceptions keep matching); the rules added for
other stacks report both.

---

## Rules

| Rule | Severity | Gate | Fires when |
|---|---|---|---|
| `unconditional-docs-route` | medium | `fastapi` | a `FastAPI(` call has no `docs_url=` in its window, outside an env guard |
| `fastapi-redoc-or-openapi-served` | medium | `fastapi` | `docs_url=None` is set but neither `redoc_url=` nor `openapi_url=None` is, so `/redoc` and `/openapi.json` stay served |
| `fastapi-schema-still-served` | low | `fastapi` | `docs_url=None` and `redoc_url=None` are both set but `openapi_url` is not (or is a literal path), so `/openapi.json` stays served |
| `swagger-ui-express-mounted` | medium | `express` | `swagger-ui-express` (`serve` / `setup`) is mounted by `use`/`get`/`all` with no env condition around it and no auth middleware in the same call |
| `nest-swagger-setup-unguarded` | medium | `nestjs` | `SwaggerModule.setup(` is not under an env or flag condition |
| `springdoc-enabled-in-prod` | low | `spring` | a springdoc-openapi or springfox dependency is declared and no `springdoc.api-docs.enabled=false` / `springdoc.swagger-ui.enabled=false` (or `springfox.documentation.enabled=false`) appears in `application.*`, `bootstrap.*` or a prod-profile file |
| `static-openapi-spec-in-web-root` | low | any of the above | an `openapi.*` / `swagger.*` spec file sits under `public/`, `static/` or `wwwroot/` |

`applies()` is true when any of `fastapi`, `express`, `nestjs` or `spring` is detected, and each rule
runs only on its own feature, so a FastAPI repo behaves exactly as before. The schema-still-served,
Spring and static-spec rules are **surfacing**: they flag a configuration to confirm, not a proven exposure, so they rank below
a proven finding of the same severity.

---

## FastAPI detail

FastAPI enables `/docs`, `/redoc` and `/openapi.json` by default. `openapi_url=None` removes all three at
once, so it is the recommended fix:
```python
app = FastAPI(openapi_url=None)
```
Or a conditional based on environment:
```python
app = FastAPI(
    openapi_url=None if not DEBUG else "/openapi.json",
)
```

1. For each `FastAPI(` call the next 15 lines are checked for a `docs_url=` setting. When one is present
   the developer has thought about it: an explicit path such as `docs_url="/docs"` is a deliberate choice
   and is not reported.
2. The one exception is `docs_url=None` on its own. It turns Swagger UI off but leaves `/redoc` and the
   schema served, so `fastapi-redoc-or-openapi-served` fires unless `redoc_url=` is set to anything or
   `openapi_url=None` is present. `docs_url=None if not DEBUG else "/docs"` is a conditional, not a disable.
3. With no `docs_url=` at all, `openapi_url=None` in the constructor's own arguments keeps the guard
   silent: it disables `/docs`, `/redoc` and `/openapi.json` together, so nothing is exposed. (Before this
   change it fired.) A bare `FastAPI()` fires exactly as before.
4. The 5 preceding lines are checked for an env guard (`if not DEBUG`, `if settings.ENV != "production"`).
5. Test, example and fixture paths are skipped, and so are a commented-out constructor and a docstring
   example.

`docs_url=None, redoc_url=None` with no `openapi_url=None` now fires `fastapi-schema-still-served` (low,
surfacing): both UIs are off but `/openapi.json` still describes every route. It stays silent when
`openapi_url=None` is present, when `openapi_url` is an env-conditional in either order
(`None if PROD else "/openapi.json"` or `"/openapi.json" if DEBUG else None`), when it is a
non-literal value (a settings attribute, an f-string, a concatenation, `'/x'.strip()`,
`'/a' or None`), when `redoc_url` is set to anything other than `None`, and when `docs_url` is a
path or a conditional. Only one quoted string as the whole value counts as a literal path; a
triple-quoted path is not read as one and stays silent. `docs_url="/docs"` (an explicit path) stays
silent as a deliberate choice, even
though the docs are served. The remediation of every FastAPI finding recommends `openapi_url=None`.

---

## Express, NestJS and Spring detail

**Express.** The file must import `swagger-ui-express` (default, namespace, `require` or named members).
A `use` / `get` / `all` call whose arguments mention `serve`, `serveFiles` or `setup` of that import is a
mount. It is silent when another argument of the same call reads as an auth gate (`requireAuth`,
`basicAuth(...)`, `passport.authenticate(...)`), or when the call sits under an env or flag condition: an
enclosing `if` or `else` block, `cond && app.use(...)`, a single-statement `if`, or an earlier
`if (<production>) return;`. A condition that turns the docs **on** in production
(`NODE_ENV === 'production'`, `isProd`, `!== 'development'`) is not a guard, and an `else` branch is read
as the inverse of its `if`.

**NestJS.** `SwaggerModule.setup(` is checked with the same env and flag reading. There is no auth
argument to read, so only a condition silences it.

**Spring.** The `pom.xml`, `build.gradle` and `build.gradle.kts` dependency is read with comments blanked;
test-scoped and `testImplementation` dependencies, `-bom` imports, build plugins and `dependencyManagement`
entries do not count. A disable counts from `application.*` / `bootstrap.*` (properties or YAML, nested or
dotted keys) and from a `-prod`, `-production`, `-live` or `-release` profile file, anywhere in the
repository; a `${...}` placeholder counts unless its default is `true`. A `-dev` or `-test` profile does
not. The guard cannot see Spring Security rules, so a docs path that is already authenticated is still
reported: that is why the rule is low severity and surfacing.

**Static spec files.** `openapi.json|yaml|yml` and `swagger.json|yaml|yml` are checked by file name, and
the content must open as an OpenAPI or Swagger document so a file that merely shares the name is ignored.

JS scanning reads comment-stripped text, so a call in a comment or a string does not fire, and vendored
`node_modules` copies are never walked.

---

## Suppression

Inline pragma `security: allow-api-docs` in a real comment:

- FastAPI: `# security: allow-api-docs` on the `FastAPI(` line.
- Express and NestJS: `// security: allow-api-docs` on the line of the `use(` / `setup(` call.
- Spring build files and YAML or XML specs: a comment anywhere in the file (those grammars have no
  per-line comment view here, so the pragma is file-scoped).
- A JSON spec cannot carry a comment; record the decision in the exceptions file.

A pragma quoted inside a string is not a comment and does not suppress.

---

## Tests

`tests/guards/test_api_docs_exposed.py` carries a still-fires and a stays-silent case per rule and per
trait: the byte-identical existing finding, `openapi_url=None` (silent) next to a bare constructor and a
custom `openapi_url` path (both still fire), env, flag, auth-middleware and early-return guards, the
prod-only conditions that must not count as guards, comments, strings, test and vendored paths, the
pragma in a comment and in a string, dev and test Spring profiles, test-scoped and BOM dependencies, and
literal-path cases for each JS/TS extension and each web root. The canary plants one Express mount; the
other rules are covered by the literal-path unit tests because the canary is guard-granular.

---

## Known limitations

- Static and lexical only: auth applied app-wide or on a router elsewhere, Spring Security rules, a
  condition in the file that calls a docs helper, and what a web server does with a static directory are
  not visible.
- A docs mount placed inside a helper that another file calls under a condition is reported; use the
  pragma.
- The Spring disable is matched repo-wide, so in a multi-module build one module's disable silences
  another module's dependency.
- `docs_url="/docs"` or another explicit path is never reported, even though it is exposed.
- `FastAPI(docs_url=None, redoc_url=None, **kwargs)` is reported although the kwargs may carry
  `openapi_url=None`; use the pragma.
- An Express mount whose router is protected by auth where it is attached, not in the `use` call, is
  reported.

---

## Next proposal

`supabase-service-role` — Supabase `service_role` key in client-facing code bypasses all RLS.
CRITICAL severity. Complements Dean's existing `public_table_rls` guard.

# Citations

[1] agentsec checklist items `6a-api-docs-disabled-prod` (FastAPI) and `6a-api-docs-disabled-prod-other-stacks` (§6a)
[2] OWASP:A05
[3] CWE-200
