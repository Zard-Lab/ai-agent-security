from __future__ import annotations

import shutil

from agentsec.findings import Finding
from agentsec.guards.api_docs_exposed import ApiDocsExposedGuard
from tests.guards._common import *  # noqa: F401,F403


def test_api_docs_flags_bare_fastapi(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n", encoding="utf-8")
    findings = ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path))
    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert findings[0].rule == "api-docs-exposed/unconditional-docs-route"

def test_api_docs_passes_docs_url_none(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)\n", encoding="utf-8"
    )
    assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == []

def test_api_docs_passes_inside_env_guard(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "import os\n"
        "if not os.getenv('DEBUG'):\n"
        "    app = FastAPI()\n", encoding="utf-8"
    )
    assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == []

def test_api_docs_passes_with_pragma(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()  # security: allow-api-docs\n", encoding="utf-8"
    )
    assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == []

def test_api_docs_passes_is_production_idiom(tmp_path: Path) -> None:
    # T2e precision: the `is_production` / `is_prod` predicate idiom guards the constructor —
    # `\bproduction\b` alone missed it (the `_` before `p` blocks the word boundary).
    (tmp_path / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "from settings import settings\n"
        "if not settings.is_production:\n"
        "    app = FastAPI()\n", encoding="utf-8"
    )
    assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == []

def test_api_docs_skips_test_app(tmp_path: Path) -> None:
    # T2e precision: a FastAPI() built in a test file is not a production docs exposure.
    sub = tmp_path / "tests"
    sub.mkdir()
    (sub / "test_app.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n", encoding="utf-8")
    assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == []

def test_api_docs_silent_on_commented_and_docstring_constructor(tmp_path: Path) -> None:
    # FP-bait (#424): a `# app = FastAPI()` comment or a docstring FastAPI() example must not fire.
    (tmp_path / "main.py").write_text(
        '"""Example: app = FastAPI() with no docs_url."""\n'
        "# app = FastAPI()\n"
        "x = 1\n",
        encoding="utf-8",
    )
    assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == []

def test_api_docs_na_without_fastapi_feature() -> None:
    prof = mkprofile(Path("/tmp"), features={"python"})
    assert ApiDocsExposedGuard().applies(prof) is False

def test_api_docs_exposed_pragma_quoted_in_a_string_on_the_line_still_fires(tmp_path: Path) -> None:
    # #1040: the pragma quoted in a string on the FastAPI( line is not a comment; neutral run = control.
    for note in ("# reviewed", "# security: allow-api-docs"):
        (tmp_path / "main.py").write_text(
            f'from fastapi import FastAPI\napp = FastAPI(); _note = "{note}"\n', encoding="utf-8"
        )
        assert len(ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path))) == 1, note



# --- widened gate -----------------------------------------------------------------------------------
_RULE_REDOC = "api-docs-exposed/fastapi-redoc-or-openapi-served"
_RULE_EXPRESS = "api-docs-exposed/swagger-ui-express-mounted"
_RULE_NEST = "api-docs-exposed/nest-swagger-setup-unguarded"
_RULE_SPRING = "api-docs-exposed/springdoc-enabled-in-prod"
_RULE_SPEC = "api-docs-exposed/static-openapi-spec-in-web-root"
_RULE_BARE = "api-docs-exposed/unconditional-docs-route"


def _prof(root: Path, *features: str) -> StackProfile:
    return mkprofile(root, features=set(features), python_dirs=["."])


def _reset(root: Path) -> None:
    for child in root.iterdir():
        shutil.rmtree(child) if child.is_dir() else child.unlink()


def _write(root: Path, name: str, body: str) -> Path:
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body, encoding="utf-8")
    return p


def _rules(root: Path, *features: str) -> list[str]:
    return sorted(f.rule for f in ApiDocsExposedGuard().run(root, _prof(root, *features)))


def test_applies_widened_to_express_nestjs_spring_and_still_na_elsewhere() -> None:
    g = ApiDocsExposedGuard()
    for feat in ("fastapi", "express", "nestjs", "spring"):
        assert g.applies(mkprofile(Path("/tmp"), features={"python", feat})) is True, feat
    assert g.applies(mkprofile(Path("/tmp"), features={"python", "react", "angular"})) is False


def test_other_stack_rules_do_not_run_on_a_fastapi_only_profile(tmp_path: Path) -> None:
    # Each rule is gated on its OWN feature: an Express mount in a fastapi-only repo is not scanned.
    _write(tmp_path, "docs.js", _EXPRESS_BARE)
    _write(tmp_path, "pom.xml", _POM_SPRINGDOC)
    assert _rules(tmp_path, "fastapi", "python") == []


# --- FastAPI: the false-positive fix and the redoc/openapi rule ---------------------------------------
def test_fastapi_openapi_url_none_alone_is_silent(tmp_path: Path) -> None:
    # FP fix: openapi_url=None disables /docs, /redoc and /openapi.json, nothing is exposed.
    _write(tmp_path, "main.py", "from fastapi import FastAPI\napp = FastAPI(openapi_url=None)\n")
    assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == []


def test_fastapi_openapi_url_none_multiline_is_silent(tmp_path: Path) -> None:
    _write(
        tmp_path, "main.py",
        "from fastapi import FastAPI\napp = FastAPI(\n    title='x',\n    openapi_url=None,\n)\n",
    )
    assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == []


def test_fastapi_openapi_url_none_in_another_call_does_not_silence_a_bare_app(tmp_path: Path) -> None:
    # Still-fires direction of the FP fix: the None belongs to a different call below the constructor.
    _write(
        tmp_path, "main.py",
        "from fastapi import FastAPI\napp = FastAPI()\nother = Thing(openapi_url=None)\n",
    )
    findings = ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path))
    assert [f.rule for f in findings] == [_RULE_BARE]


def test_fastapi_openapi_url_custom_path_still_fires(tmp_path: Path) -> None:
    _write(tmp_path, "main.py", "from fastapi import FastAPI\napp = FastAPI(openapi_url='/api/openapi.json')\n")
    assert _rules(tmp_path, "fastapi", "python") == [_RULE_BARE]


def test_fastapi_existing_finding_is_byte_identical(tmp_path: Path) -> None:
    # Regression: the rule id, message, remediation, standards, severity and location of the existing
    # finding are what an exception or fingerprint was written against.
    _write(tmp_path, "main.py", "from fastapi import FastAPI\napp = FastAPI()\n")
    (f,) = ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path))
    assert f.rule == _RULE_BARE
    assert f.severity == "medium"
    assert f.location == "main.py:2"
    assert f.title == "FastAPI interactive docs enabled unconditionally"
    assert f.standards == ["OWASP:A05"]
    assert f.message == (
        "FastAPI() at this location has no docs_url= setting. "
        "The default /docs and /redoc routes expose the full API schema "
        "and a live 'try it out' console to anyone in production."
    )
    # The remediation now recommends openapi_url=None; it is not part of the fingerprint.
    assert f.remediation == (
        "Add openapi_url=None to disable /docs, /redoc and the schema together in production. "
        "Or guard the constructor: "
        "`FastAPI(openapi_url=None if not DEBUG else '/openapi.json')`. "
        "If exposure is intentional suppress with `# security: allow-api-docs`."
    )
    # Identity pin: rule, location and message[:120] are what the fingerprint hashes.
    assert f.message[:120] == (
        "FastAPI() at this location has no docs_url= setting. "
        "The default /docs and /redoc routes expose the full API schema "
        "and a live 'try it out' console to anyone in production."
    )[:120]


def test_fastapi_redoc_finding_identity_and_remediation(tmp_path: Path) -> None:
    _write(tmp_path, "main.py", "from fastapi import FastAPI\napp = FastAPI(docs_url=None)\n")
    (f,) = ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path))
    assert f.rule == _RULE_REDOC
    assert f.location == "main.py:2"
    assert f.message[:120] == (
        "FastAPI() sets docs_url=None but neither redoc_url=None nor openapi_url=None. "
        "Swagger UI is off, yet /redoc and the full /openapi.json schema are still served "
        "to anyone in production."
    )[:120]
    assert "Set openapi_url=None" in f.remediation


def test_fastapi_docs_url_none_alone_fires_redoc_rule(tmp_path: Path) -> None:
    _write(tmp_path, "main.py", "from fastapi import FastAPI\napp = FastAPI(docs_url=None)\n")
    (f,) = ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path))
    assert f.rule == _RULE_REDOC
    assert f.severity == "medium"
    assert f.location == "main.py:2"
    assert f.standards == ["OWASP:A05", "CWE-200"]


def test_fastapi_docs_url_none_multiline_fires_redoc_rule(tmp_path: Path) -> None:
    _write(
        tmp_path, "main.py",
        "from fastapi import FastAPI\napp = FastAPI(\n    title='x',\n    docs_url=None,\n    version='1',\n)\n",
    )
    assert _rules(tmp_path, "fastapi", "python") == [_RULE_REDOC]


def test_fastapi_redoc_rule_silent_when_redoc_or_openapi_also_disabled(tmp_path: Path) -> None:
    for ctor in (
        "FastAPI(docs_url=None, openapi_url=None)",
        "FastAPI(docs_url=None, redoc_url=None, openapi_url=None)",
        "FastAPI(docs_url=None, openapi_url=None if not DEBUG else '/openapi.json')",
    ):
        _write(tmp_path, "main.py", f"from fastapi import FastAPI\napp = {ctor}\n")
        assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == [], ctor


def test_fastapi_explicit_docs_url_path_is_left_alone(tmp_path: Path) -> None:
    # Deliberate choice, unchanged by this rule: an explicit docs path is not reported.
    for ctor in ("FastAPI(docs_url='/docs')", "FastAPI(docs_url='/hidden', redoc_url=None)"):
        _write(tmp_path, "main.py", f"from fastapi import FastAPI\napp = {ctor}\n")
        assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == [], ctor


def test_fastapi_conditional_docs_url_is_not_read_as_a_disable(tmp_path: Path) -> None:
    # `None if not DEBUG else "/docs"` is an env switch, not docs_url=None: no redoc finding.
    _write(
        tmp_path, "main.py",
        "from fastapi import FastAPI\napp = FastAPI(docs_url=None if not DEBUG else '/docs')\n",
    )
    assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == []


def test_fastapi_explicit_redoc_url_with_docs_none_is_deliberate(tmp_path: Path) -> None:
    _write(tmp_path, "main.py", "from fastapi import FastAPI\napp = FastAPI(docs_url=None, redoc_url='/redoc')\n")
    assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == []


def test_fastapi_redoc_rule_honours_env_guard_pragma_comment_and_nonproduct(tmp_path: Path) -> None:
    ctor = "app = FastAPI(docs_url=None)"
    _write(tmp_path, "a.py", f"from fastapi import FastAPI\nif not DEBUG:\n    {ctor}\n")
    _write(tmp_path, "b.py", f"from fastapi import FastAPI\n{ctor}  # security: allow-api-docs\n")
    _write(tmp_path, "c.py", f'from fastapi import FastAPI\n# {ctor}\n"""{ctor}"""\n')
    _write(tmp_path, "tests/d.py", f"from fastapi import FastAPI\n{ctor}\n")
    assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == []


def test_fastapi_redoc_rule_pragma_in_a_string_does_not_suppress(tmp_path: Path) -> None:
    _write(
        tmp_path, "main.py",
        'from fastapi import FastAPI\napp = FastAPI(docs_url=None); _n = "# security: allow-api-docs"\n',
    )
    assert _rules(tmp_path, "fastapi", "python") == [_RULE_REDOC]


# --- Express: swagger-ui-express ----------------------------------------------------------------------
_EXPRESS_BARE = (
    "const express = require('express');\n"
    "const swaggerUi = require('swagger-ui-express');\n"
    "const app = express();\n"
    "app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(spec));\n"
)
_UI_HEAD = "const swaggerUi = require('swagger-ui-express');\n"
_UI_MOUNT = "app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(spec));"


def _express(root: Path, body: str, name: str = "src/app.js") -> list[Finding]:
    _reset(root)
    _write(root, name, body)
    return ApiDocsExposedGuard().run(root, _prof(root, "express", "javascript"))


def test_express_unguarded_mount_fires(tmp_path: Path) -> None:
    (f,) = _express(tmp_path, _EXPRESS_BARE)
    assert f.rule == _RULE_EXPRESS
    assert f.severity == "medium"
    assert f.location.replace("\\", "/") == "src/app.js:4"
    assert f.standards == ["OWASP:A05", "CWE-200"]


def test_express_import_forms_and_named_members_fire(tmp_path: Path) -> None:
    bodies = {
        "a.ts": "import swaggerUi from 'swagger-ui-express';\napp.use('/docs', swaggerUi.serve, swaggerUi.setup(s));\n",
        "b.ts": "import * as ui from 'swagger-ui-express';\napp.use('/docs', ui.serve, ui.setup(s));\n",
        "c.ts": "import { serve, setup } from 'swagger-ui-express';\napp.use('/docs', serve, setup(s));\n",
        "d.js": "const { serve: sv, setup } = require('swagger-ui-express');\nrouter.use('/docs', sv, setup(s));\n",
        "e.js": "const ui = require('swagger-ui-express');\napp.get('/docs', ui.setup(s));\n",
        "f.js": "const ui = require('swagger-ui-express');\napp.use(\n  '/docs',\n  ...ui.serve,\n  ui.setup(s)\n);\n",
    }
    for name, body in bodies.items():
        got = _express(tmp_path, body, name)
        assert [f.rule for f in got] == [_RULE_EXPRESS], name
        (tmp_path / name).unlink()


def test_express_env_guards_stay_silent(tmp_path: Path) -> None:
    mount = _UI_MOUNT
    guarded = {
        "if_block": f"if (process.env.NODE_ENV !== 'production') {{\n  {mount}\n}}\n",
        "if_inline": f"if (process.env.NODE_ENV !== 'production') {mount}\n",
        "dev_eq": f"if (process.env.NODE_ENV === 'development') {{\n  {mount}\n}}\n",
        "flag": f"if (process.env.ENABLE_DOCS === 'true') {{\n  {mount}\n}}\n",
        "and": f"process.env.NODE_ENV !== 'production' && {mount}\n",
        "is_dev": f"if (isDev) {{\n  {mount}\n}}\n",
        "not_prod": f"if (!isProduction) {{\n  {mount}\n}}\n",
        "nested": f"function docs(app) {{\n  if (config.enableDocs) {{\n    {mount}\n  }}\n}}\n",
        "else_of_prod": (
            "if (process.env.NODE_ENV === 'production') {\n  hardening();\n} else {\n  " + mount + "\n}\n"
        ),
        "early_return": (
            "function docs(app) {\n  if (process.env.NODE_ENV === 'production') return;\n  " + mount + "\n}\n"
        ),
    }
    for name, body in guarded.items():
        assert _express(tmp_path, _UI_HEAD + body, "app.js") == [], name


def test_express_prod_only_condition_is_not_a_guard(tmp_path: Path) -> None:
    # Still-fires direction of the env guard: a condition that turns the docs ON in production.
    mount = _UI_MOUNT
    for name, body in {
        "prod_eq": f"if (process.env.NODE_ENV === 'production') {{\n  {mount}\n}}\n",
        "not_dev": f"if (process.env.NODE_ENV !== 'development') {{\n  {mount}\n}}\n",
        "is_prod": f"if (isProd) {{\n  {mount}\n}}\n",
        "else_of_dev": f"if (process.env.NODE_ENV !== 'production') {{\n  dev();\n}} else {{\n  {mount}\n}}\n",
        "unrelated_if": f"if (spec) {{\n  {mount}\n}}\n",
        "unrelated_env": f"if (process.env.PORT) {{\n  {mount}\n}}\n",
    }.items():
        got = _express(tmp_path, _UI_HEAD + body, "app.js")
        assert [f.rule for f in got] == [_RULE_EXPRESS], name


def test_express_auth_middleware_in_the_same_call_stays_silent(tmp_path: Path) -> None:
    for mount in (
        "app.use('/api-docs', requireAuth, swaggerUi.serve, swaggerUi.setup(spec));",
        "app.use('/api-docs', basicAuth({ users: { admin: pw } }), swaggerUi.serve, swaggerUi.setup(spec));",
        "app.use('/api-docs', passport.authenticate('jwt'), swaggerUi.serve, swaggerUi.setup(spec));",
    ):
        assert _express(tmp_path, _UI_HEAD + mount + "\n", "app.js") == [], mount


def test_express_non_auth_middleware_and_auth_option_inside_setup_do_not_silence(tmp_path: Path) -> None:
    # `persistAuthorization` lives INSIDE the swagger setup() call: it is the UI option, not an auth gate.
    mounts = (
        "app.use('/api-docs', helmet(), swaggerUi.serve, swaggerUi.setup(spec));",
        "app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(spec, { swaggerOptions: { persistAuthorization: true } }));",
    )
    for mount in mounts:
        got = _express(tmp_path, _UI_HEAD + mount + "\n", "app.js")
        assert [f.rule for f in got] == [_RULE_EXPRESS], mount


def test_express_comment_string_and_non_mount_stay_silent(tmp_path: Path) -> None:
    for body in (
        "// app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(spec));\n",
        "/* app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(spec)); */\n",
        "const note = \"app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(spec))\";\n",
        "app.use('/api', router);\n",
        "const html = swaggerUi.generateHTML(spec);\n",
    ):
        assert _express(tmp_path, _UI_HEAD + body, "app.js") == [], body
    # A file that never imports swagger-ui-express is not read, even with a look-alike call.
    assert _express(tmp_path, "app.use('/docs', swaggerUi.serve, swaggerUi.setup(s));\n", "b.js") == []


def test_express_nonproduct_and_vendored_copies_are_skipped(tmp_path: Path) -> None:
    for name in ("test/app.js", "tests/app.js", "examples/app.js", "src/app.spec.js", "node_modules/pkg/app.js"):
        assert _express(tmp_path, _EXPRESS_BARE, name) == [], name


def test_express_pragma_on_the_mount_line_suppresses_only_that_line(tmp_path: Path) -> None:
    mount = _UI_MOUNT
    assert _express(tmp_path, _UI_HEAD + mount + "  // security: allow-api-docs\n", "a.js") == []
    # A pragma on another line of the file does not silence the mount.
    other = _express(tmp_path, _UI_HEAD + "// security: allow-api-docs\n" + mount + "\n", "b.js")
    assert [f.rule for f in other] == [_RULE_EXPRESS]
    # Quoted in a string on the mount line, it is not a comment.
    body = _UI_HEAD + mount + " const n = \"// security: allow-api-docs\";\n"
    assert [f.rule for f in _express(tmp_path, body, "c.js")] == [_RULE_EXPRESS]


def test_express_rule_literal_path_surfaces(tmp_path: Path) -> None:
    # The canary is guard-granular, so name each JS/TS surface by literal path.
    for name in ("src/docs.ts", "server.mjs", "lib/x.cjs", "web/a.tsx", "web/b.jsx"):
        got = _express(tmp_path, _EXPRESS_BARE, name)
        assert [f.location.replace("\\", "/") for f in got] == [f"{name}:4"], name
        (tmp_path / name).unlink()


# --- NestJS: SwaggerModule.setup ----------------------------------------------------------------------
def _nest(root: Path, body: str, name: str = "src/main.ts") -> list[Finding]:
    _reset(root)
    _write(root, name, body)
    return ApiDocsExposedGuard().run(root, _prof(root, "nestjs", "javascript"))


_NEST_HEAD = "import { SwaggerModule, DocumentBuilder } from '@nestjs/swagger';\n"
_NEST_SETUP = "SwaggerModule.setup('api', app, document);"


def test_nest_unguarded_setup_fires(tmp_path: Path) -> None:
    body = (
        _NEST_HEAD + "async function bootstrap() {\n"
        "  const document = SwaggerModule.createDocument(app, cfg);\n  " + _NEST_SETUP + "\n}\n"
    )
    (f,) = _nest(tmp_path, body)
    assert f.rule == _RULE_NEST
    assert f.severity == "medium"
    assert f.location.replace("\\", "/") == "src/main.ts:4"
    assert f.standards == ["OWASP:A05", "CWE-200"]


def test_nest_guarded_setup_stays_silent(tmp_path: Path) -> None:
    for name, body in {
        "env": f"if (process.env.NODE_ENV !== 'production') {{\n  {_NEST_SETUP}\n}}\n",
        "flag": f"if (configService.get('ENABLE_SWAGGER')) {{\n  {_NEST_SETUP}\n}}\n",
        "env_flag": f"if (process.env.SWAGGER_ENABLED === 'true') {{\n  {_NEST_SETUP}\n}}\n",
        "ternary_and": f"process.env.NODE_ENV !== 'production' && {_NEST_SETUP}\n",
        "dev": f"if (isDevelopment) {{\n  {_NEST_SETUP}\n}}\n",
    }.items():
        assert _nest(tmp_path, _NEST_HEAD + body) == [], name


def test_nest_prod_only_condition_still_fires(tmp_path: Path) -> None:
    body = _NEST_HEAD + f"if (process.env.NODE_ENV === 'production') {{\n  {_NEST_SETUP}\n}}\n"
    assert [f.rule for f in _nest(tmp_path, body)] == [_RULE_NEST]


def test_nest_comment_string_nonproduct_pragma_stay_silent(tmp_path: Path) -> None:
    assert _nest(tmp_path, _NEST_HEAD + f"// {_NEST_SETUP}\n") == []
    assert _nest(tmp_path, _NEST_HEAD + f"const s = \"{_NEST_SETUP}\";\n") == []
    assert _nest(tmp_path, _NEST_HEAD + _NEST_SETUP + "\n", "test/e2e/main.ts") == []
    assert _nest(tmp_path, _NEST_HEAD + _NEST_SETUP + "\n", "src/main.spec.ts") == []
    assert _nest(tmp_path, _NEST_HEAD + _NEST_SETUP + "\n", "node_modules/@x/y/main.ts") == []
    assert _nest(tmp_path, _NEST_HEAD + _NEST_SETUP + "  // security: allow-api-docs\n", "src/p.ts") == []


def test_nest_rule_needs_the_nestjs_feature(tmp_path: Path) -> None:
    _write(tmp_path, "src/main.ts", _NEST_HEAD + _NEST_SETUP + "\n")
    assert ApiDocsExposedGuard().run(tmp_path, _prof(tmp_path, "express", "javascript")) == []


# --- Spring: springdoc / springfox --------------------------------------------------------------------
_POM_SPRINGDOC = (
    "<project>\n<dependencies>\n"
    "  <dependency>\n"
    "    <groupId>org.springdoc</groupId>\n"
    "    <artifactId>springdoc-openapi-starter-webmvc-ui</artifactId>\n"
    "    <version>2.5.0</version>\n"
    "  </dependency>\n"
    "</dependencies>\n</project>\n"
)


def _spring(root: Path, files: dict[str, str]) -> list[Finding]:
    _reset(root)
    for name, body in files.items():
        _write(root, name, body)
    return ApiDocsExposedGuard().run(root, _prof(root, "spring", "java"))


def test_springdoc_in_pom_without_disable_fires_low_surfacing(tmp_path: Path) -> None:
    (f,) = _spring(tmp_path, {"pom.xml": _POM_SPRINGDOC})
    assert f.rule == _RULE_SPRING
    assert f.severity == "low"
    assert f.location == "pom.xml:5"
    assert f.standards == ["OWASP:A05", "CWE-200"]
    assert "Spring Security" in f.message


def test_springdoc_gradle_forms_fire(tmp_path: Path) -> None:
    for name, line in {
        "build.gradle": "dependencies {\n    implementation 'org.springdoc:springdoc-openapi-starter-webmvc-ui:2.5.0'\n}\n",
        "build.gradle.kts": 'dependencies {\n    implementation("org.springdoc:springdoc-openapi-starter-webflux-ui:2.5.0")\n}\n',
        "svc/build.gradle": "dependencies {\n  compile 'io.springfox:springfox-swagger2:2.9.2'\n}\n",
    }.items():
        got = _spring(tmp_path, {name: line})
        assert [f.rule for f in got] == [_RULE_SPRING], name
        assert got[0].location.replace("\\", "/") == f"{name}:2"
        (tmp_path / name).unlink()


def test_springdoc_disabled_in_config_stays_silent(tmp_path: Path) -> None:
    configs = {
        "application.properties": "springdoc.api-docs.enabled=false\n",
        "application.yml": "springdoc:\n  api-docs:\n    enabled: false\n",
        "src/main/resources/application.yaml": "springdoc:\n  swagger-ui:\n    enabled: false\n",
        "src/main/resources/application-prod.properties": "springdoc.swagger-ui.enabled = false\n",
        "src/main/resources/application-prod.yml": "springdoc.api-docs.enabled: false\n",
        "bootstrap.yml": "springfox:\n  documentation:\n    enabled: false\n",
        "application-production.yml": "springdoc:\n  api-docs:\n    enabled: ${DOCS_ENABLED:false}\n",
    }
    for name, body in configs.items():
        got = _spring(tmp_path, {"pom.xml": _POM_SPRINGDOC, name: body})
        assert got == [], name
        (tmp_path / name).unlink()


def test_springdoc_config_that_does_not_count_still_fires(tmp_path: Path) -> None:
    # Still-fires direction: enabled, a default-on placeholder, a dev/test profile, a comment, another key.
    configs = {
        "application.properties": "springdoc.api-docs.enabled=true\n",
        "application.yml": "springdoc:\n  api-docs:\n    enabled: ${DOCS:true}\n",
        "application-dev.properties": "springdoc.api-docs.enabled=false\n",
        "src/test/resources/application.properties": "springdoc.api-docs.enabled=false\n",
        "application-test.yml": "springdoc:\n  api-docs:\n    enabled: false\n",
        "other.properties": "springdoc.api-docs.enabled=false\n",
        "application2.properties": "# springdoc.api-docs.enabled=false\n",
        "application3.yml": "springdoc:\n  api-docs:\n    path: /v3/api-docs\n",
        "src/main/resources/application.yml": "springdoc:\n  cache:\n    disabled: true\n  api-docs:\n    path: /x\n",
    }
    for name, body in configs.items():
        got = _spring(tmp_path, {"pom.xml": _POM_SPRINGDOC, name: body})
        assert [f.rule for f in got] == [_RULE_SPRING], name
        (tmp_path / name).unlink()


def test_springdoc_not_a_runtime_dependency_stays_silent(tmp_path: Path) -> None:
    bodies = {
        "commented": "<project>\n<!--\n<dependency><artifactId>springdoc-openapi-ui</artifactId></dependency>\n-->\n</project>\n",
        "test_scope": (
            "<project><dependencies><dependency>\n<artifactId>springdoc-openapi-ui</artifactId>\n"
            "<scope>test</scope>\n</dependency></dependencies></project>\n"
        ),
        "bom": "<project><dependencies><dependency>\n<artifactId>springdoc-openapi-bom</artifactId>\n</dependency></dependencies></project>\n",
        "managed": (
            "<project><dependencyManagement><dependencies><dependency>\n"
            "<artifactId>springdoc-openapi-starter-webmvc-ui</artifactId>\n"
            "</dependency></dependencies></dependencyManagement></project>\n"
        ),
        "plugin": "<project><build><plugins><plugin>\n<artifactId>springdoc-openapi-maven-plugin</artifactId>\n</plugin></plugins></build></project>\n",
    }
    for name, body in bodies.items():
        assert _spring(tmp_path, {"pom.xml": body}) == [], name
    for name, body in {
        "line_comment": "dependencies {\n    // implementation 'org.springdoc:springdoc-openapi-ui:1.7.0'\n}\n",
        "block_comment": "dependencies {\n    /* implementation 'org.springdoc:springdoc-openapi-ui:1.7.0' */\n}\n",
        "test_config": "dependencies {\n    testImplementation 'org.springdoc:springdoc-openapi-ui:1.7.0'\n}\n",
        "plugin": "plugins {\n    id 'org.springdoc.openapi-gradle-plugin' version '1.9.0'\n}\n",
    }.items():
        assert _spring(tmp_path, {"build.gradle": body}) == [], name


def test_springdoc_nonproduct_manifest_and_pragma(tmp_path: Path) -> None:
    assert _spring(tmp_path, {"examples/demo/pom.xml": _POM_SPRINGDOC}) == []
    assert _spring(tmp_path, {"src/test/pom.xml": _POM_SPRINGDOC}) == []
    pragma = _POM_SPRINGDOC.replace("<project>", "<project>\n<!-- security: allow-api-docs -->", 1)
    assert _spring(tmp_path, {"pom.xml": pragma}) == []


def test_springdoc_rule_needs_the_spring_feature(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", _POM_SPRINGDOC)
    assert ApiDocsExposedGuard().run(tmp_path, _prof(tmp_path, "java", "express")) == []


def test_springdoc_and_static_spec_rules_are_surfacing_and_the_others_are_not() -> None:
    from agentsec.findings import _is_review_finding

    def mk(rule: str) -> Finding:
        return Finding(
            check_id="api-docs-exposed", severity="low", title="t", location="x:1", message="m",
            remediation="r", rule=rule, standards=["OWASP:A05"],
        )

    assert _is_review_finding(mk(_RULE_SPRING)) is True
    assert _is_review_finding(mk(_RULE_SPEC)) is True
    for rule in (_RULE_BARE, _RULE_REDOC, _RULE_EXPRESS, _RULE_NEST):
        assert _is_review_finding(mk(rule)) is False, rule


# --- static spec in a web root ------------------------------------------------------------------------
_SPEC_JSON = '{\n  "openapi": "3.0.1",\n  "info": {"title": "x", "version": "1"}\n}\n'
_SPEC_YAML = "openapi: 3.0.1\ninfo:\n  title: x\n  version: '1'\n"


def _spec(root: Path, name: str, body: str, *features: str) -> list[Finding]:
    _reset(root)
    _write(root, name, body)
    return ApiDocsExposedGuard().run(root, _prof(root, *(features or ("express", "javascript"))))


def test_static_spec_in_web_root_fires_on_every_root_and_stack(tmp_path: Path) -> None:
    for name in (
        "public/openapi.json", "static/swagger.json", "wwwroot/openapi.yaml",
        "src/main/resources/static/openapi.yml", "app/static/swagger.yaml", "web/public/api/openapi.json",
    ):
        for feat in ("fastapi", "express", "nestjs", "spring"):
            body = _SPEC_YAML if name.endswith(("yaml", "yml")) else _SPEC_JSON
            got = _spec(tmp_path, name, body, feat)
            assert [(f.rule, f.location.replace("\\", "/")) for f in got] == [(_RULE_SPEC, f"{name}:1")], (name, feat)
        (tmp_path / name).unlink()


def test_static_spec_swagger_two_and_minified_json_fire(tmp_path: Path) -> None:
    got = _spec(tmp_path, "public/swagger.json", '{"swagger":"2.0","info":{}}')
    assert [f.rule for f in got] == [_RULE_SPEC]
    got = _spec(tmp_path, "static/openapi.json", '{"info":{},"openapi":"3.1.0"}')
    assert [f.rule for f in got] == [_RULE_SPEC]


def test_static_spec_fp_bait_stays_silent(tmp_path: Path) -> None:
    for name, body in {
        "docs/openapi.json": _SPEC_JSON,                        # not a web root
        "openapi.json": _SPEC_JSON,                             # repo root
        "src/main/resources/openapi.yaml": _SPEC_YAML,          # resources, not static/
        "public/swagger.json": '{"name": "not a spec"}',        # shares the name only
        "public/openapi.yaml": "name: not-a-spec\n",
        "public/spec.json": _SPEC_JSON,                         # other name
        "public/tests/openapi.json": _SPEC_JSON,                # test tree
        "public/examples/openapi.json": _SPEC_JSON,
        "node_modules/pkg/public/openapi.json": _SPEC_JSON,     # vendored copy
        "public/openapi.yaml.bak": _SPEC_YAML,
    }.items():
        assert _spec(tmp_path, name, body) == [], name


def test_static_spec_yaml_pragma_suppresses_and_a_quoted_one_does_not(tmp_path: Path) -> None:
    assert _spec(tmp_path, "public/openapi.yaml", "# security: allow-api-docs\n" + _SPEC_YAML) == []
    # Quoted in a YAML string value, it is not a comment.
    body = _SPEC_YAML + "x-note: '# security: allow-api-docs'\n"
    assert [f.rule for f in _spec(tmp_path, "static/openapi.yaml", body)] == [_RULE_SPEC]


def test_static_spec_needs_a_gated_stack(tmp_path: Path) -> None:
    _write(tmp_path, "public/openapi.json", _SPEC_JSON)
    assert ApiDocsExposedGuard().run(tmp_path, _prof(tmp_path, "react", "javascript")) == []


def test_all_new_rules_are_distinct_from_the_existing_rule_id() -> None:
    rules = {_RULE_REDOC, _RULE_EXPRESS, _RULE_NEST, _RULE_SPRING, _RULE_SPEC}
    assert _RULE_BARE not in rules and len(rules) == 5


# --- FastAPI: schema still served (low, surfacing) ----------------------------------------------------
_RULE_SCHEMA = "api-docs-exposed/fastapi-schema-still-served"


def _fa(root: Path, ctor: str) -> list[Finding]:
    _write(root, "main.py", f"from fastapi import FastAPI\napp = {ctor}\n")
    return ApiDocsExposedGuard().run(root, _fastapi_prof(root))


def test_schema_still_served_fires_when_docs_and_redoc_off(tmp_path: Path) -> None:
    for ctor in (
        "FastAPI(docs_url=None, redoc_url=None)",
        "FastAPI(redoc_url=None, docs_url=None, title='x')",
        "FastAPI(docs_url=None, redoc_url=None, openapi_url='/api/openapi.json')",
    ):
        (f,) = _fa(tmp_path, ctor)
        assert f.rule == _RULE_SCHEMA, ctor
        assert f.severity == "low"
        assert f.location == "main.py:2"
        assert f.standards == ["OWASP:A05", "CWE-200"]
        assert "openapi_url=None" in f.remediation


def test_schema_still_served_multiline_fires(tmp_path: Path) -> None:
    _write(
        tmp_path, "main.py",
        "from fastapi import FastAPI\napp = FastAPI(\n    docs_url=None,\n    redoc_url=None,\n)\n",
    )
    assert _rules(tmp_path, "fastapi", "python") == [_RULE_SCHEMA]


def test_schema_still_served_is_surfacing() -> None:
    assert _RULE_SCHEMA in ApiDocsExposedGuard.surfacing_rule_prefixes


def test_schema_still_served_silent_fp_bait(tmp_path: Path) -> None:
    for ctor in (
        "FastAPI(openapi_url=None)",
        "FastAPI(docs_url=None, redoc_url=None, openapi_url=None)",
        "FastAPI(docs_url=None, redoc_url=None, openapi_url=None if PROD else '/openapi.json')",
        "FastAPI(docs_url=None, redoc_url=None, openapi_url=settings.openapi_url)",
        "FastAPI(docs_url='/docs', redoc_url=None)",
        "FastAPI(docs_url=None, redoc_url='/redoc')",
        "FastAPI(docs_url=None if not DEBUG else '/docs', redoc_url=None)",
        "FastAPI(docs_url=None, redoc_url=None if not DEBUG else '/redoc')",
    ):
        assert _fa(tmp_path, ctor) == [], ctor


def test_schema_still_served_quote_first_conditional_is_silent(tmp_path: Path) -> None:
    # #1246 review M1: a conditional that starts with the path is an env switch, like the
    # None-first spelling, so it is silent. Only a single string literal as the WHOLE value is a path.
    for ctor in (
        "FastAPI(docs_url=None, redoc_url=None, openapi_url='/openapi.json' if DEBUG else None)",
        'FastAPI(docs_url=None, redoc_url=None, openapi_url="/openapi.json" if settings.debug else None)',
        "FastAPI(\n    docs_url=None,\n    redoc_url=None,\n    openapi_url='/openapi.json' if DEBUG else None,\n)",
    ):
        assert _fa(tmp_path, ctor) == [], ctor


def test_schema_still_served_literal_path_as_whole_value_still_fires(tmp_path: Path) -> None:
    # The narrowing above must not lose a literal path, whatever follows it in the call.
    for ctor in (
        "FastAPI(docs_url=None, redoc_url=None, openapi_url='/openapi.json')",
        'FastAPI(docs_url=None, redoc_url=None, openapi_url="/openapi.json", title="x")',
        "FastAPI(docs_url=None, redoc_url=None, openapi_url = '/openapi.json' )",
        "FastAPI(\n    docs_url=None,\n    redoc_url=None,\n    openapi_url='/openapi.json',\n)",
        "FastAPI(\n    docs_url=None,\n    redoc_url=None,\n    openapi_url='/openapi.json'  # public schema\n)",
        "FastAPI(\n    docs_url=None,\n    redoc_url=None,\n    openapi_url='/openapi.json',  # public\n)",
    ):
        assert [f.rule for f in _fa(tmp_path, ctor)] == [_RULE_SCHEMA], ctor


def test_schema_still_served_kwargs_splat_fires_as_documented(tmp_path: Path) -> None:
    # #1246 review L1: an `openapi_url` passed through **kwargs is invisible, so the rule fires.
    ctor = "FastAPI(docs_url=None, redoc_url=None, **kwargs)"
    assert [f.rule for f in _fa(tmp_path, ctor)] == [_RULE_SCHEMA]


def test_schema_still_served_docs_enabled_behind_a_dev_guard_is_silent(tmp_path: Path) -> None:
    _write(
        tmp_path, "main.py",
        "from fastapi import FastAPI\nif DEBUG:\n    app = FastAPI(docs_url=None, redoc_url=None)\n",
    )
    assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == []


def test_schema_still_served_pragma_comment_and_nonproduct(tmp_path: Path) -> None:
    ctor = "app = FastAPI(docs_url=None, redoc_url=None)"
    _write(tmp_path, "a.py", f"from fastapi import FastAPI\n{ctor}  # security: allow-api-docs\n")
    _write(tmp_path, "c.py", f'from fastapi import FastAPI\n# {ctor}\n"""{ctor}"""\n')
    _write(tmp_path, "tests/d.py", f"from fastapi import FastAPI\n{ctor}\n")
    assert ApiDocsExposedGuard().run(tmp_path, _fastapi_prof(tmp_path)) == []
    _write(tmp_path, "b.py", f'from fastapi import FastAPI\n{ctor}; _n = "# security: allow-api-docs"\n')
    assert _rules(tmp_path, "fastapi", "python") == [_RULE_SCHEMA]


def test_existing_fastapi_rules_unchanged_by_schema_rule(tmp_path: Path) -> None:
    assert [f.rule for f in _fa(tmp_path, "FastAPI()")] == [_RULE_BARE]
    assert [f.rule for f in _fa(tmp_path, "FastAPI(docs_url=None)")] == [_RULE_REDOC]
    assert _fa(tmp_path, "FastAPI(docs_url='/docs')") == []


def test_schema_still_served_non_literal_values_are_silent(tmp_path: Path) -> None:
    # #1246 round-2 L3: the wiki promises these stay silent; pin each one.
    for value in ("'/a' + P", "f'/{P}/o.json'", "'/x'.strip()", "'/a' or None"):
        ctor = f"FastAPI(docs_url=None, redoc_url=None, openapi_url={value})"
        assert _fa(tmp_path, ctor) == [], ctor


def test_schema_still_served_triple_quoted_path_is_silent_by_design(tmp_path: Path) -> None:
    # #1246 round-2 L1: a triple-quoted literal stopped firing when only a single quoted string
    # counted as a path. It is exotic and the miss is the safe direction, so it is pinned.
    for ctor in (
        'FastAPI(docs_url=None, redoc_url=None, openapi_url="""/openapi.json""")',
        "FastAPI(docs_url=None, redoc_url=None, openapi_url='''/openapi.json''')",
        'FastAPI(\n    docs_url=None,\n    redoc_url=None,\n    openapi_url="""\n/openapi.json\n""",\n)',
    ):
        assert _fa(tmp_path, ctor) == [], ctor


def test_schema_still_served_literal_followed_by_several_comment_lines_still_fires(tmp_path: Path) -> None:
    # #1246 round-2 L2: one comment line was allowed after the literal, two were not.
    for ctor in (
        "FastAPI(\n    docs_url=None,\n    redoc_url=None,\n    openapi_url='/x'  # a\n    # b\n)",
        "FastAPI(\n    docs_url=None,\n    redoc_url=None,\n    openapi_url='/x',  # a\n    # b\n    # c\n)",
    ):
        assert [f.rule for f in _fa(tmp_path, ctor)] == [_RULE_SCHEMA], ctor
    # FP-bait for the widening: comment lines do not turn a conditional into a literal.
    ctor = "FastAPI(\n    docs_url=None,\n    redoc_url=None,\n    openapi_url='/x' if DEBUG else None  # a\n    # b\n)"
    assert _fa(tmp_path, ctor) == []
