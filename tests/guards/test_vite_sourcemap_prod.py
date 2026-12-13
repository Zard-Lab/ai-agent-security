from __future__ import annotations

import pytest

from agentsec.guards.vite_sourcemap_prod import ViteSourcemapProdGuard
from tests.guards._common import *  # noqa: F401,F403


def test_vite_sourcemap_prod_flags_build_sourcemap_true(tmp_path: Path) -> None:
    (tmp_path / "vite.config.ts").write_text(
        "export default {\n  build: {\n    sourcemap: true\n  }\n}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"frontend"})
    findings = ViteSourcemapProdGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "vite-sourcemap-prod/build-sourcemap-true"
    assert findings[0].severity == "medium"

def test_vite_sourcemap_prod_flags_inline(tmp_path: Path) -> None:
    (tmp_path / "vite.config.js").write_text(
        'export default {\n  build: {\n    sourcemap: "inline"\n  }\n}\n',
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"frontend"})
    findings = ViteSourcemapProdGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "vite-sourcemap-prod/build-sourcemap-true"

def test_vite_sourcemap_prod_flags_top_level(tmp_path: Path) -> None:
    (tmp_path / "vite.config.ts").write_text(
        "export default {\n  sourcemap: true\n}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"frontend"})
    findings = ViteSourcemapProdGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "vite-sourcemap-prod/build-sourcemap-true"

def test_vite_sourcemap_prod_silent_server_block(tmp_path: Path) -> None:
    (tmp_path / "vite.config.ts").write_text(
        "export default {\n  server: {\n    sourcemap: true\n  }\n}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"frontend"})
    findings = ViteSourcemapProdGuard().run(tmp_path, profile)
    assert findings == []

def test_vite_sourcemap_prod_flags_build_when_server_block_present(tmp_path: Path) -> None:
    # H10 (FN): a `server: {}` block earlier in the file must not silence a real
    # `build: { sourcemap: true }` — the old "server word in lookback" heuristic did.
    (tmp_path / "vite.config.ts").write_text(
        "export default {\n"
        "  server: {\n    port: 3000\n  },\n"
        "  build: {\n    sourcemap: true\n  }\n"
        "}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"frontend", "react"})
    findings = ViteSourcemapProdGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "vite-sourcemap-prod/build-sourcemap-true"

def test_vite_sourcemap_prod_silent_commented_out(tmp_path: Path) -> None:
    (tmp_path / "vite.config.ts").write_text(
        "export default {\n  build: {\n    // sourcemap: true\n  }\n}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"frontend"})
    findings = ViteSourcemapProdGuard().run(tmp_path, profile)
    assert findings == []

def test_vite_sourcemap_prod_silent_false(tmp_path: Path) -> None:
    (tmp_path / "vite.config.ts").write_text(
        "export default { build: { sourcemap: false } }\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"frontend"})
    findings = ViteSourcemapProdGuard().run(tmp_path, profile)
    assert findings == []

def test_vite_sourcemap_prod_pragma_silences(tmp_path: Path) -> None:
    content = "// security: allow-vite-sourcemap\nexport default { build: { sourcemap: true } }\n"
    (tmp_path / "vite.config.ts").write_text(content, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"frontend"})
    findings = ViteSourcemapProdGuard().run(tmp_path, profile)
    assert findings == []

def test_vite_sourcemap_prod_not_applies_no_frontend(tmp_path: Path) -> None:
    profile = mkprofile(tmp_path, features={"python", "fastapi"})
    assert not ViteSourcemapProdGuard().applies(profile)

def test_vite_sourcemap_prod_silent_quoted_server_block(tmp_path: Path) -> None:
    # #293 FP direction: a quoted "server" block name must still be recognized as
    # the dev-only server block, not treated as an anonymous/unknown block.
    (tmp_path / "vite.config.ts").write_text(
        'export default {\n  "server": {\n    sourcemap: true\n  }\n}\n',
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"frontend", "react"})
    findings = ViteSourcemapProdGuard().run(tmp_path, profile)
    assert findings == []

def test_vite_sourcemap_prod_flags_quoted_build_and_key(tmp_path: Path) -> None:
    # #293 FN direction (the more security-relevant one): a quoted "build" block AND
    # a quoted "sourcemap" key together must still fire — this used to be silently missed.
    (tmp_path / "vite.config.ts").write_text(
        'export default {\n  "build": {\n    "sourcemap": true\n  }\n}\n',
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"frontend", "react"})
    findings = ViteSourcemapProdGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "vite-sourcemap-prod/build-sourcemap-true"

def test_vite_sourcemap_prod_flags_single_quoted_build_and_key(tmp_path: Path) -> None:
    # #293: single-quoted keys ('build' / 'sourcemap') are a legitimate JS/TS config
    # style and must fire the same as double-quoted — the widened regex uses a ["'] class,
    # so this closes the loop on the single-quote path alongside the double-quote test above.
    (tmp_path / "vite.config.ts").write_text(
        "export default {\n  'build': {\n    'sourcemap': true\n  }\n}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"frontend", "react"})
    findings = ViteSourcemapProdGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "vite-sourcemap-prod/build-sourcemap-true"


def test_vite_sourcemap_hostile_brace_file_is_linear(tmp_path: Path) -> None:
    # Regression (issue #419): the block tracker searched the whole `text[:i]` prefix per `{`
    # (slice copy + `$`-anchored scan) — O(n²) on a brace-heavy hostile config. The name search
    # is now a bounded 200-char window. Actual ~0.05s; quadratic at this size takes minutes.
    import time

    (tmp_path / "vite.config.ts").write_text("x:{" * 60_000, encoding="utf-8")
    start = time.monotonic()
    findings = ViteSourcemapProdGuard().run(tmp_path, mkprofile(tmp_path, features={"frontend"}))
    assert time.monotonic() - start < 5.0, "quadratic prefix scan reintroduced"
    assert findings == []


def test_vite_sourcemap_name_found_within_window(tmp_path: Path) -> None:
    # The bounded window still resolves the naming identifier across realistic whitespace.
    (tmp_path / "vite.config.ts").write_text(
        "export default {\n  build:\n  {\n    sourcemap: true\n  }\n}\n",
        encoding="utf-8",
    )
    findings = ViteSourcemapProdGuard().run(tmp_path, mkprofile(tmp_path, features={"frontend"}))
    assert len(findings) == 1


# --- shared helpers for the multi-stack rules -------------------------------------------------------

_PRAGMA_JS = "// security: allow-vite-sourcemap\n"


def _scan(tmp_path: Path, files: dict[str, str], features: set[str]) -> list:
    for name, body in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body, encoding="utf-8")
    return ViteSourcemapProdGuard().run(tmp_path, mkprofile(tmp_path, features=features))


def _rules(findings: list) -> list[str]:
    return [f.rule for f in findings]


# --- regression: the original Vite finding is byte-identical -----------------------------------------


def test_vite_existing_finding_is_byte_identical(tmp_path: Path) -> None:
    # Pinned against the pre-extension guard: same rule id, title, severity, location, standards,
    # message head and fingerprint, so existing exceptions and pragmas keep matching.
    body = "export default {\n  server: { port: 3000 },\n  build: {\n    sourcemap: true\n  }\n}\n"
    findings = _scan(tmp_path, {"vite.config.ts": body}, {"frontend"})
    assert len(findings) == 1
    f = findings[0]
    assert f.rule == "vite-sourcemap-prod/build-sourcemap-true"
    assert f.check_id == "vite-sourcemap-prod"
    assert f.severity == "medium"
    assert f.location == "vite.config.ts:4"
    assert f.standards == ["OWASP:A05"]
    assert f.title == "Vite build sourcemaps enabled in production"
    assert f.message.startswith(
        'A `sourcemap: true` or `sourcemap: "inline"` setting outside the `server:` block causes Vite to bundle'
    )
    assert f.fingerprint() == "b1c96368aa8ddf2b"


def test_vite_existing_rule_comes_first_in_line_order(tmp_path: Path) -> None:
    body = 'export default {\n  build: {\n    sourcemap: true\n  },\n  other: { sourcemap: "hidden" }\n}\n'
    findings = _scan(tmp_path, {"vite.config.ts": body}, {"frontend"})
    assert _rules(findings) == [
        "vite-sourcemap-prod/build-sourcemap-true",
        "vite-sourcemap-prod/vite-hidden-sourcemap",
    ]
    assert [f.severity for f in findings] == ["medium", "low"]


# --- block comments (the pre-existing false positive) -------------------------------------------------


def test_vite_silent_inside_block_comment(tmp_path: Path) -> None:
    body = "export default {\n  build: {\n    /* sourcemap: true */\n    minify: true\n  }\n}\n"
    assert _scan(tmp_path, {"vite.config.ts": body}, {"frontend"}) == []


def test_vite_silent_inside_multiline_block_comment(tmp_path: Path) -> None:
    body = "export default {\n  build: {\n    /*\n      sourcemap: true,\n      sourcemap: 'inline',\n    */\n  }\n}\n"
    assert _scan(tmp_path, {"vite.config.ts": body}, {"frontend"}) == []


def test_vite_silent_in_trailing_comment_and_still_fires_next_to_a_comment(tmp_path: Path) -> None:
    quiet = "export default {\n  build: { minify: true } // sourcemap: true\n}\n"
    assert _scan(tmp_path, {"vite.config.ts": quiet}, {"frontend"}) == []
    loud = "export default {\n  build: {\n    /* old: sourcemap: false */\n    sourcemap: true\n  }\n}\n"
    findings = _scan(tmp_path, {"vite.config.ts": loud}, {"frontend"})
    assert _rules(findings) == ["vite-sourcemap-prod/build-sourcemap-true"]
    assert findings[0].location == "vite.config.ts:4"


# --- vite-hidden-sourcemap ---------------------------------------------------------------------------


def test_vite_hidden_flags_build_hidden(tmp_path: Path) -> None:
    body = "export default {\n  build: {\n    sourcemap: 'hidden'\n  }\n}\n"
    findings = _scan(tmp_path, {"vite.config.ts": body}, {"frontend"})
    assert _rules(findings) == ["vite-sourcemap-prod/vite-hidden-sourcemap"]
    assert findings[0].severity == "low"
    assert findings[0].location == "vite.config.ts:3"
    assert findings[0].standards == ["OWASP:A05", "CWE-540"]


def test_vite_hidden_silent_in_server_block_comment_string_and_false(tmp_path: Path) -> None:
    cases = [
        "export default {\n  server: {\n    sourcemap: 'hidden'\n  }\n}\n",
        "export default {\n  build: {\n    // sourcemap: 'hidden'\n  }\n}\n",
        "export default {\n  build: {\n    /* sourcemap: 'hidden' */\n  }\n}\n",
        "export default {\n  note: \"set sourcemap: 'hidden' later\"\n}\n",
        "export default { build: { sourcemap: false } }\n",
    ]
    for body in cases:
        assert _scan(tmp_path, {"vite.config.ts": body}, {"frontend"}) == [], body


def test_vite_hidden_skips_nonproduct_path_but_true_rule_still_fires_there(tmp_path: Path) -> None:
    body = "export default { build: { sourcemap: 'hidden' } }\n"
    assert _scan(tmp_path, {"examples/app/vite.config.ts": body}, {"frontend"}) == []
    loud = "export default { build: { sourcemap: true } }\n"
    findings = _scan(tmp_path, {"examples/app/vite.config.ts": loud}, {"frontend"})
    assert _rules(findings) == ["vite-sourcemap-prod/build-sourcemap-true"]


def test_vite_pragma_silences_hidden_too(tmp_path: Path) -> None:
    body = _PRAGMA_JS + "export default { build: { sourcemap: 'hidden' } }\n"
    assert _scan(tmp_path, {"vite.config.ts": body}, {"frontend"}) == []


def test_vite_pragma_quoted_in_a_string_does_not_silence(tmp_path: Path) -> None:
    body = "const n = '// security: allow-vite-sourcemap'\nexport default { build: { sourcemap: 'hidden' } }\n"
    assert _rules(_scan(tmp_path, {"vite.config.ts": body}, {"frontend"})) == [
        "vite-sourcemap-prod/vite-hidden-sourcemap"
    ]


# --- applicability and feature gates -----------------------------------------------------------------


def test_applies_for_each_supported_stack_and_not_for_others(tmp_path: Path) -> None:
    g = ViteSourcemapProdGuard()
    for feat in ("frontend", "nextjs", "webpack", "angular"):
        assert g.applies(mkprofile(tmp_path, features={feat})), feat
    for feats in (set(), {"python", "fastapi"}, {"spring"}, {"nestjs"}):
        assert not g.applies(mkprofile(tmp_path, features=feats)), feats


def test_each_rule_is_gated_on_its_own_stack_feature(tmp_path: Path) -> None:
    files = {
        "next.config.js": "module.exports = { productionBrowserSourceMaps: true }\n",
        "webpack.config.js": "module.exports = { devtool: 'source-map' }\n",
        "angular.json": _angular("", '"sourceMap": true'),
    }
    # `frontend` alone reaches none of the three.
    assert _scan(tmp_path, files, {"frontend"}) == []
    assert _rules(_scan(tmp_path, files, {"nextjs"})) == ["vite-sourcemap-prod/next-production-browser-sourcemaps"]
    assert _rules(_scan(tmp_path, files, {"webpack"})) == ["vite-sourcemap-prod/webpack-devtool-sourcemap"]
    assert _rules(_scan(tmp_path, files, {"angular"})) == ["vite-sourcemap-prod/angular-production-sourcemap"]


def test_vite_rules_do_not_run_without_the_frontend_feature(tmp_path: Path) -> None:
    # Unchanged behaviour: before the extension a repo without `frontend` skipped this guard entirely.
    body = "export default { build: { sourcemap: true } }\n"
    assert _scan(tmp_path, {"vite.config.ts": body}, {"webpack"}) == []


# --- next-production-browser-sourcemaps ----------------------------------------------------------------


def test_next_flags_production_browser_sourcemaps_true(tmp_path: Path) -> None:
    body = (
        "/** @type {import('next').NextConfig} */\nconst nextConfig = {\n"
        "  productionBrowserSourceMaps: true,\n}\nmodule.exports = nextConfig\n"
    )
    findings = _scan(tmp_path, {"next.config.js": body}, {"nextjs"})
    assert _rules(findings) == ["vite-sourcemap-prod/next-production-browser-sourcemaps"]
    assert findings[0].severity == "medium"
    assert findings[0].location == "next.config.js:3"
    assert findings[0].standards == ["OWASP:A05", "CWE-540"]


def test_next_flags_every_config_extension_quoted_key_and_assignment(tmp_path: Path) -> None:
    for name in ("next.config.js", "next.config.mjs", "next.config.ts", "next.config.cjs"):
        findings = _scan(tmp_path, {name: "export default { productionBrowserSourceMaps: true }\n"}, {"nextjs"})
        assert len(findings) == 1, name
        (tmp_path / name).unlink()
    quoted = _scan(tmp_path, {"next.config.js": 'module.exports = { "productionBrowserSourceMaps": true }\n'}, {"nextjs"})
    assert len(quoted) == 1
    assign_body = "const c = {}\nc.productionBrowserSourceMaps = true\nmodule.exports = c\n"
    assign = _scan(tmp_path, {"next.config.js": assign_body}, {"nextjs"})
    assert [f.location for f in assign] == ["next.config.js:2"]


def test_next_silent_on_false_conditional_comment_string_and_look_alikes(tmp_path: Path) -> None:
    cases = [
        "module.exports = { productionBrowserSourceMaps: false }\n",
        "module.exports = { productionBrowserSourceMaps: process.env.SOURCEMAPS === 'true' }\n",
        "module.exports = { productionBrowserSourceMaps: isCI ? true : false }\n",
        "module.exports = {\n  // productionBrowserSourceMaps: true,\n}\n",
        "module.exports = {\n  /* productionBrowserSourceMaps: true */\n}\n",
        "module.exports = { note: 'set productionBrowserSourceMaps: true to debug' }\n",
        "if (c.productionBrowserSourceMaps == true) {}\nmodule.exports = {}\n",
        "module.exports = { productionBrowserSourceMaps: trueish }\n",
        "module.exports = { experimental: {} }\n",
    ]
    for body in cases:
        assert _scan(tmp_path, {"next.config.js": body}, {"nextjs"}) == [], body


def test_next_silent_for_vendor_and_nonproduct_copies(tmp_path: Path) -> None:
    body = "module.exports = { productionBrowserSourceMaps: true }\n"
    for path in ("node_modules/some-pkg/next.config.js", "examples/demo/next.config.js", "tests/fixtures/next.config.js"):
        assert _scan(tmp_path, {path: body}, {"nextjs"}) == [], path


def test_next_pragma_silences_but_string_pragma_does_not(tmp_path: Path) -> None:
    body = "module.exports = { productionBrowserSourceMaps: true }\n"
    assert _scan(tmp_path, {"next.config.js": _PRAGMA_JS + body}, {"nextjs"}) == []
    quoted = "const n = '// security: allow-vite-sourcemap'\n" + body
    assert len(_scan(tmp_path, {"next.config.js": quoted}, {"nextjs"})) == 1


# --- webpack-devtool-sourcemap -----------------------------------------------------------------------


def test_webpack_flags_source_map_forms_with_severity(tmp_path: Path) -> None:
    expectations = {
        "source-map": "medium",
        "hidden-source-map": "medium",
        "cheap-module-source-map": "medium",
        "inline-source-map": "medium",
        "inline-cheap-source-map": "medium",
        "nosources-source-map": "low",
        "hidden-nosources-cheap-source-map": "low",
    }
    for value, severity in expectations.items():
        body = f"module.exports = {{\n  mode: 'production',\n  devtool: '{value}',\n}}\n"
        findings = _scan(tmp_path, {"webpack.config.js": body}, {"webpack"})
        assert _rules(findings) == ["vite-sourcemap-prod/webpack-devtool-sourcemap"], value
        assert findings[0].severity == severity, value
        assert findings[0].location == "webpack.config.js:3"
        assert findings[0].standards == ["OWASP:A05", "CWE-540"]


def test_webpack_production_config_names_fire(tmp_path: Path) -> None:
    body = "module.exports = { devtool: 'source-map' }\n"
    names = ("webpack.prod.js", "webpack.production.js", "webpack.config.prod.js", "webpack.prod.config.ts", "webpack.config.mjs")
    for name in names:
        assert len(_scan(tmp_path, {name: body}, {"webpack"})) == 1, name
        (tmp_path / name).unlink()


def test_webpack_silent_on_false_and_eval_forms(tmp_path: Path) -> None:
    for value in ("eval", "eval-source-map", "eval-cheap-module-source-map", "cheap-eval-source-map"):
        body = f"module.exports = {{ devtool: '{value}' }}\n"
        assert _scan(tmp_path, {"webpack.config.js": body}, {"webpack"}) == [], value
    assert _scan(tmp_path, {"webpack.config.js": "module.exports = { devtool: false }\n"}, {"webpack"}) == []


def test_webpack_silent_for_dev_named_configs_and_non_production_names(tmp_path: Path) -> None:
    body = "module.exports = { devtool: 'source-map' }\n"
    names = (
        "webpack.dev.js", "webpack.development.js", "webpack.config.dev.js", "webpack.dev.config.js",
        "webpack.config.development.ts", "webpack.common.js", "webpack.base.js", "webpack.shared.js",
    )
    for name in names:
        assert _scan(tmp_path, {name: body}, {"webpack"}) == [], name


def test_webpack_development_mode_config_is_silent_but_a_production_literal_fires(tmp_path: Path) -> None:
    dev = "module.exports = {\n  mode: 'development',\n  devtool: 'source-map',\n}\n"
    assert _scan(tmp_path, {"webpack.config.js": dev}, {"webpack"}) == []
    both = (
        "const a = { mode: 'development' }\n"
        "const b = { mode: 'production', devtool: 'source-map' }\nmodule.exports = [a, b]\n"
    )
    assert len(_scan(tmp_path, {"webpack.config.js": both}, {"webpack"})) == 1


def test_webpack_silent_when_devtool_is_conditional_on_env(tmp_path: Path) -> None:
    cases = [
        "module.exports = { devtool: process.env.NODE_ENV === 'production' ? false : 'source-map' }\n",
        "module.exports = (env, argv) => ({ devtool: argv.mode === 'production' ? false : 'eval-source-map' })\n",
        "module.exports = { devtool: isProd ? false : 'cheap-module-source-map' }\n",
    ]
    for body in cases:
        assert _scan(tmp_path, {"webpack.config.js": body}, {"webpack"}) == [], body


def test_webpack_silent_in_comment_or_string(tmp_path: Path) -> None:
    cases = [
        "module.exports = {\n  // devtool: 'source-map',\n}\n",
        "module.exports = {\n  /* devtool: 'source-map' */\n}\n",
        "module.exports = { note: \"devtool: 'source-map'\" }\n",
        "module.exports = { note: 'devtool: \"source-map\"' }\n",
    ]
    for body in cases:
        assert _scan(tmp_path, {"webpack.config.js": body}, {"webpack"}) == [], body


def test_webpack_silent_for_vendor_and_nonproduct_copies(tmp_path: Path) -> None:
    body = "module.exports = { devtool: 'source-map' }\n"
    for path in ("node_modules/pkg/webpack.config.js", "examples/app/webpack.config.js", "tests/e2e/webpack.config.js"):
        assert _scan(tmp_path, {path: body}, {"webpack"}) == [], path


def test_webpack_pragma_silences_but_string_pragma_does_not(tmp_path: Path) -> None:
    body = "module.exports = { devtool: 'source-map' }\n"
    assert _scan(tmp_path, {"webpack.config.js": _PRAGMA_JS + body}, {"webpack"}) == []
    quoted = "const n = '// security: allow-vite-sourcemap'\n" + body
    assert len(_scan(tmp_path, {"webpack.config.js": quoted}, {"webpack"})) == 1


# --- angular-production-sourcemap ----------------------------------------------------------------------


def _angular(options: str, production: str, development: str = "", target: str = "build") -> str:
    dev = f',\n          "development": {{{development}}}' if development else ""
    return (
        '{\n  "projects": {\n    "web": {\n      "architect": {\n'
        f'        "{target}": {{\n'
        '          "builder": "@angular-devkit/build-angular:browser",\n'
        f'          "options": {{{options}}},\n'
        '          "configurations": {\n'
        f'          "production": {{{production}}}{dev}\n'
        "          },\n"
        '          "defaultConfiguration": "production"\n'
        "        }\n      }\n    }\n  }\n}\n"
    )


def test_angular_flags_production_sourcemap_true(tmp_path: Path) -> None:
    body = _angular("", '"sourceMap": true')
    findings = _scan(tmp_path, {"angular.json": body}, {"angular"})
    assert _rules(findings) == ["vite-sourcemap-prod/angular-production-sourcemap"]
    assert findings[0].severity == "medium"
    assert findings[0].standards == ["OWASP:A05", "CWE-540"]
    line = int(findings[0].location.rsplit(":", 1)[1])
    assert findings[0].location.startswith("angular.json:")
    assert '"sourceMap"' in body.splitlines()[line - 1]


def test_angular_flags_scripts_object_and_hidden_is_low(tmp_path: Path) -> None:
    on = _angular("", '"sourceMap": {"scripts": true, "styles": false}')
    assert _rules(_scan(tmp_path, {"angular.json": on}, {"angular"})) == ["vite-sourcemap-prod/angular-production-sourcemap"]
    hidden = _angular("", '"sourceMap": {"scripts": true, "hidden": true}')
    findings = _scan(tmp_path, {"angular.json": hidden}, {"angular"})
    assert [f.severity for f in findings] == ["low"]


def test_angular_inherits_options_sourcemap_unless_production_overrides(tmp_path: Path) -> None:
    inherited = _angular('"sourceMap": true', '"outputHashing": "all"')
    assert len(_scan(tmp_path, {"angular.json": inherited}, {"angular"})) == 1
    overridden_false = _angular('"sourceMap": true', '"sourceMap": false')
    assert _scan(tmp_path, {"angular.json": overridden_false}, {"angular"}) == []
    scripts_off = _angular('"sourceMap": true', '"sourceMap": {"scripts": false, "styles": true}')
    assert _scan(tmp_path, {"angular.json": scripts_off}, {"angular"}) == []


def test_angular_silent_for_development_config_and_missing_production(tmp_path: Path) -> None:
    dev_only = _angular("", '"outputHashing": "all"', development='"sourceMap": true')
    assert _scan(tmp_path, {"angular.json": dev_only}, {"angular"}) == []
    no_prod = (
        '{"projects":{"web":{"architect":{"build":{"builder":"@angular-devkit/build-angular:browser",'
        '"options":{"sourceMap":true},"configurations":{"development":{"sourceMap":true}}}}}}}'
    )
    assert _scan(tmp_path, {"angular.json": no_prod}, {"angular"}) == []


def test_angular_silent_on_false_styles_only_and_non_build_targets(tmp_path: Path) -> None:
    assert _scan(tmp_path, {"angular.json": _angular("", '"sourceMap": false')}, {"angular"}) == []
    assert _scan(tmp_path, {"angular.json": _angular("", '"sourceMap": {"styles": true}')}, {"angular"}) == []
    karma = _angular("", '"sourceMap": true', target="test").replace(
        "@angular-devkit/build-angular:browser", "@angular-devkit/build-angular:karma"
    )
    assert _scan(tmp_path, {"angular.json": karma}, {"angular"}) == []


def test_angular_invalid_json_is_silent_not_an_error(tmp_path: Path) -> None:
    for body in ('{"projects": {', "not json at all", "[]", '{"projects": []}', ""):
        assert _scan(tmp_path, {"angular.json": body}, {"angular"}) == [], body


def test_angular_json_with_comments_still_parses(tmp_path: Path) -> None:
    body = "// angular workspace\n" + _angular("", '"sourceMap": true /* debug */')
    assert len(_scan(tmp_path, {"angular.json": body}, {"angular"})) == 1


def test_angular_nonproduct_path_and_pragma(tmp_path: Path) -> None:
    body = _angular("", '"sourceMap": true')
    assert _scan(tmp_path, {"examples/demo/angular.json": body}, {"angular"}) == []
    assert _scan(tmp_path, {"node_modules/x/angular.json": body}, {"angular"}) == []
    with_pragma = "// security: allow-vite-sourcemap\n" + body
    assert len(_scan(tmp_path, {"angular.json": "// plain note\n" + body}, {"angular"})) == 1  # control
    assert _scan(tmp_path, {"angular.json": with_pragma}, {"angular"}) == []


def test_angular_two_projects_get_distinct_locations(tmp_path: Path) -> None:
    one = _angular("", '"sourceMap": true')
    second_project = one.split('"projects": {\n', 1)[1].replace('"web"', '"admin"', 1)
    merged = one.rstrip()[:-1].rstrip()[:-1].rstrip() + ",\n" + second_project
    findings = _scan(tmp_path, {"angular.json": merged}, {"angular"})
    assert len(findings) == 2
    assert len({f.location for f in findings}) == 2


# --- cra-sourcemap-default-on ------------------------------------------------------------------------


def _cra_pkg(build: str = "react-scripts build", extra: str = "") -> str:
    return (
        '{\n  "name": "app",\n  "dependencies": {\n    "react": "^18.0.0",\n    "react-scripts": "5.0.1"\n  },\n'
        f'  "scripts": {{\n    "start": "react-scripts start",\n    "build": "{build}"{extra}\n  }}\n}}\n'
    )


def test_cra_flags_default_build(tmp_path: Path) -> None:
    findings = _scan(tmp_path, {"package.json": _cra_pkg()}, {"frontend"})
    assert _rules(findings) == ["vite-sourcemap-prod/cra-sourcemap-default-on"]
    assert findings[0].severity == "low"
    assert findings[0].location == "package.json:5"
    assert findings[0].standards == ["OWASP:A05", "CWE-540"]


def test_cra_flags_craco_explicit_true_and_devdependency(tmp_path: Path) -> None:
    assert len(_scan(tmp_path, {"package.json": _cra_pkg("craco build")}, {"frontend"})) == 1
    explicit_true = _cra_pkg("GENERATE_SOURCEMAP=true react-scripts build")
    assert len(_scan(tmp_path, {"package.json": explicit_true}, {"frontend"})) == 1
    dev_dep = _cra_pkg().replace('"dependencies"', '"devDependencies"')
    assert len(_scan(tmp_path, {"package.json": dev_dep}, {"frontend"})) == 1


def test_cra_silent_when_build_script_disables_maps(tmp_path: Path) -> None:
    builds = (
        "GENERATE_SOURCEMAP=false react-scripts build",
        "cross-env GENERATE_SOURCEMAP=false react-scripts build",
        "set GENERATE_SOURCEMAP=false&& react-scripts build",
    )
    for build in builds:
        assert _scan(tmp_path, {"package.json": _cra_pkg(build)}, {"frontend"}) == [], build
    pre = _cra_pkg("react-scripts build", extra=',\n    "prebuild": "export GENERATE_SOURCEMAP=false"')
    assert _scan(tmp_path, {"package.json": pre}, {"frontend"}) == []


def test_cra_silent_when_env_file_disables_maps(tmp_path: Path) -> None:
    for env in (".env", ".env.production", ".env.production.local"):
        files = {"package.json": _cra_pkg(), env: "# build flags\nGENERATE_SOURCEMAP=false\n"}
        assert _scan(tmp_path, files, {"frontend"}) == [], env
        (tmp_path / env).unlink()


def test_cra_commented_or_true_env_does_not_mitigate(tmp_path: Path) -> None:
    files = {"package.json": _cra_pkg(), ".env": "# GENERATE_SOURCEMAP=false\nGENERATE_SOURCEMAP=true\n"}
    assert len(_scan(tmp_path, files, {"frontend"})) == 1


def test_cra_silent_when_docker_or_ci_disables_maps(tmp_path: Path) -> None:
    docker = {"package.json": _cra_pkg(), "Dockerfile": "FROM node:20\nENV GENERATE_SOURCEMAP=false\nRUN npm run build\n"}
    assert _scan(tmp_path, docker, {"frontend"}) == []
    (tmp_path / "Dockerfile").unlink()
    ci = {".github/workflows/build.yml": "jobs:\n  b:\n    env:\n      GENERATE_SOURCEMAP: false\n"}
    assert _scan(tmp_path, {"package.json": _cra_pkg(), **ci}, {"frontend"}) == []


def test_cra_silent_without_cra_build_or_dependency(tmp_path: Path) -> None:
    # react-scripts only runs the tests while a different bundler builds.
    assert _scan(tmp_path, {"package.json": _cra_pkg("vite build")}, {"frontend"}) == []
    no_dep = '{\n  "dependencies": {"react": "18"},\n  "scripts": {"build": "react-scripts build"}\n}\n'
    assert _scan(tmp_path, {"package.json": no_dep}, {"frontend"}) == []
    mention = '{\n  "name": "react-scripts-notes",\n  "scripts": {"build": "vite build"}\n}\n'
    assert _scan(tmp_path, {"package.json": mention}, {"frontend"}) == []
    assert _scan(tmp_path, {"package.json": "{ not json"}, {"frontend"}) == []


def test_cra_silent_for_vendor_and_nonproduct_copies_and_pragma(tmp_path: Path) -> None:
    for path in ("node_modules/cra-template/package.json", "examples/cra/package.json", "tests/fixtures/package.json"):
        assert _scan(tmp_path, {path: _cra_pkg()}, {"frontend"}) == [], path
    pragma = _cra_pkg().replace('"name": "app",', '"name": "app",\n  "//": "security: allow-vite-sourcemap",')
    assert _scan(tmp_path, {"package.json": pragma}, {"frontend"}) == []


# --- canary: the plant is guard-granular, so each rule above is proven on a literal path ------------------


def test_canary_plant_still_proves_the_original_rule() -> None:
    plant = ViteSourcemapProdGuard.canary_plant
    assert plant is not None
    assert plant.expects == frozenset({"vite-sourcemap-prod/build-sourcemap-true"})
    assert set(plant.files) == {"vite.config.js"}


# --- review follow-ups: CRA env scope, Angular multi-target lines ---------------------------------------


def test_cra_env_development_test_and_example_do_not_mitigate(tmp_path: Path) -> None:
    # `react-scripts build` never reads these files, so GENERATE_SOURCEMAP=false in them is no mitigation.
    for env in (".env.development", ".env.development.local", ".env.test", ".env.example"):
        files = {"package.json": _cra_pkg(), env: "GENERATE_SOURCEMAP=false\n"}
        assert _rules(_scan(tmp_path, files, {"frontend"})) == ["vite-sourcemap-prod/cra-sourcemap-default-on"], env
        (tmp_path / env).unlink()


def test_cra_the_four_build_env_files_all_mitigate(tmp_path: Path) -> None:
    for env in (".env", ".env.local", ".env.production", ".env.production.local"):
        files = {"package.json": _cra_pkg(), env: "GENERATE_SOURCEMAP=false\n"}
        assert _scan(tmp_path, files, {"frontend"}) == [], env
        (tmp_path / env).unlink()


def test_angular_second_build_target_of_a_project_gets_its_own_line(tmp_path: Path) -> None:
    body = (
        '{\n  "projects": {\n    "web": {\n      "architect": {\n'
        '        "build": {\n          "builder": "@angular-devkit/build-angular:browser",\n'
        '          "configurations": {\n            "production": {\n              "sourceMap": true\n            }\n          }\n        },\n'
        '        "build2": {\n          "builder": "@angular-devkit/build-angular:browser",\n'
        '          "configurations": {\n            "production": {\n              "sourceMap": true\n            }\n          }\n        }\n'
        "      }\n    }\n  }\n}\n"
    )
    findings = _scan(tmp_path, {"angular.json": body}, {"angular"})
    lines = [int(f.location.rsplit(":", 1)[1]) for f in findings]
    assert len(lines) == 2 and lines[0] != lines[1] and min(lines) > 1
    assert all('"sourceMap"' in body.splitlines()[n - 1] for n in lines)


# --- committed source maps in dist/ and build/ -------------------------------------------------

_MAP = '{"version":3,"sources":["src/a.ts"],"sourcesContent":["export const a = 1"],"mappings":"AAAA"}'
_BUILD_RULE = "vite-sourcemap-prod/committed-sourcemap-in-build-output"
_TRUNC_RULE = "vite-sourcemap-prod/build-output-scan-truncated"


def _build_repo(root: Path, folder: str = "dist", *, maps: int = 1) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "vite.config.ts").write_text("export default {}\n", encoding="utf-8")
    out = root / folder / "assets"
    out.mkdir(parents=True)
    for i in range(maps):
        (out / f"index-{i}.js").write_text("console.log(1)\n", encoding="utf-8")
        (out / f"index-{i}.js.map").write_text(_MAP, encoding="utf-8")


def _run(root: Path) -> list:
    return ViteSourcemapProdGuard().run(root, mkprofile(root, features={"frontend"}))


def test_build_output_committed_map_fires(tmp_path: Path) -> None:
    _build_repo(tmp_path)
    findings = _run(tmp_path)
    assert [f.rule for f in findings] == [_BUILD_RULE]
    assert findings[0].severity == "low"
    assert findings[0].location.replace("\\", "/") == "dist/assets/index-0.js.map"
    assert "sourcesContent" in findings[0].message


def test_build_output_build_folder_and_css_map_fire(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "build" / "static").mkdir(parents=True)
    (tmp_path / "build" / "static" / "main.css.map").write_text(_MAP, encoding="utf-8")
    assert [f.rule for f in _run(tmp_path)] == [_BUILD_RULE]


def test_build_output_nested_package_fires(tmp_path: Path) -> None:
    _build_repo(tmp_path / "apps" / "web")
    assert [f.rule for f in _run(tmp_path)] == [_BUILD_RULE]


def test_build_output_no_maps_is_silent(tmp_path: Path) -> None:
    _build_repo(tmp_path, maps=0)
    (tmp_path / "dist" / "assets" / "app.js").write_text("1\n", encoding="utf-8")
    assert _run(tmp_path) == []


def test_build_output_no_build_folder_is_silent(tmp_path: Path) -> None:
    (tmp_path / "vite.config.ts").write_text("export default {}\n", encoding="utf-8")
    assert _run(tmp_path) == []


def test_build_output_gitignored_dist_is_silent(tmp_path: Path) -> None:
    _build_repo(tmp_path)
    (tmp_path / ".gitignore").write_text("dist/\n", encoding="utf-8")
    assert _run(tmp_path) == []


def test_build_output_gitignored_map_pattern_is_silent(tmp_path: Path) -> None:
    _build_repo(tmp_path)
    (tmp_path / ".gitignore").write_text("*.map\n", encoding="utf-8")
    assert _run(tmp_path) == []


def test_build_output_unrelated_gitignore_still_fires(tmp_path: Path) -> None:
    _build_repo(tmp_path)
    (tmp_path / ".gitignore").write_text("node_modules/\n*.log\n", encoding="utf-8")
    assert [f.rule for f in _run(tmp_path)] == [_BUILD_RULE]


def test_build_output_pragma_in_vite_config_is_silent(tmp_path: Path) -> None:
    _build_repo(tmp_path)
    (tmp_path / "vite.config.ts").write_text(
        "// security: allow-vite-sourcemap\nexport default {}\n", encoding="utf-8"
    )
    assert _run(tmp_path) == []


def test_build_output_pragma_in_package_json_is_silent(tmp_path: Path) -> None:
    _build_repo(tmp_path)
    (tmp_path / "package.json").write_text(
        '{"name": "x", "//": "security: allow-vite-sourcemap"}\n', encoding="utf-8"
    )
    assert _run(tmp_path) == []


def test_build_output_pragma_only_in_a_string_does_not_silence(tmp_path: Path) -> None:
    _build_repo(tmp_path)
    (tmp_path / "vite.config.ts").write_text(
        'const note = "security: allow-vite-sourcemap"\nexport default {}\n', encoding="utf-8"
    )
    assert [f.rule for f in _run(tmp_path)] == [_BUILD_RULE]


def test_build_output_file_that_is_not_a_source_map_is_silent(tmp_path: Path) -> None:
    _build_repo(tmp_path, maps=0)
    (tmp_path / "dist" / "notes.js.map").write_text("not a map\n", encoding="utf-8")
    assert _run(tmp_path) == []


def test_build_output_fixture_path_is_silent(tmp_path: Path) -> None:
    _build_repo(tmp_path / "tests" / "fixtures" / "app")
    assert _run(tmp_path) == []


def test_build_output_file_cap_with_a_map_says_so_in_the_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentsec.guards import vite_sourcemap_prod as mod

    monkeypatch.setattr(mod, "_BUILD_MAX_FILES", 3)
    _build_repo(tmp_path, maps=1)  # index-0.js, index-0.js.map
    for i in range(5):
        (tmp_path / "dist" / "assets" / f"z{i}.txt").write_text("x", encoding="utf-8")
    findings = _run(tmp_path)
    assert [f.rule for f in findings] == [_BUILD_RULE]
    assert "more maps may exist" in findings[0].message


def test_build_output_file_cap_without_a_map_is_not_a_clean_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentsec.guards import vite_sourcemap_prod as mod

    monkeypatch.setattr(mod, "_BUILD_MAX_FILES", 3)
    _build_repo(tmp_path, maps=0)
    for i in range(6):
        (tmp_path / "dist" / f"f{i}.txt").write_text("x", encoding="utf-8")
    findings = _run(tmp_path)
    assert [f.rule for f in findings] == [_TRUNC_RULE]
    assert findings[0].severity == "info"


def test_build_output_under_the_caps_adds_no_truncation_note(tmp_path: Path) -> None:
    _build_repo(tmp_path)
    findings = _run(tmp_path)
    assert all(f.rule != _TRUNC_RULE for f in findings)
    assert "more maps may exist" not in findings[0].message


def test_build_output_folder_cap_is_disclosed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentsec.guards import vite_sourcemap_prod as mod

    monkeypatch.setattr(mod, "_BUILD_MAX_DIRS_LISTED", 3)
    (tmp_path / "vite.config.ts").write_text("export default {}\n", encoding="utf-8")
    for i in range(6):
        (tmp_path / f"pkg{i}").mkdir()
    assert [f.rule for f in _run(tmp_path)] == [_TRUNC_RULE]


def test_build_output_symlinked_build_dir_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    (outside / "assets").mkdir(parents=True)
    (outside / "assets" / "a.js.map").write_text(_MAP, encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "vite.config.ts").write_text("export default {}\n", encoding="utf-8")
    try:
        (repo / "dist").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not permitted on this host")
    assert _run(repo) == []


# --- #1251 review M-1: a narrow .gitignore must not silence the whole build folder ------------


@pytest.mark.parametrize(
    "gitignore",
    [
        "dist/*.map\n",  # does not reach into dist/assets/
        "*.map\n!dist/assets/index-0.js.map\n",  # the real map is re-included
        "/dist/index.js.map\n",  # names a file that is not the real map
    ],
)
def test_build_output_narrow_gitignore_still_fires(tmp_path: Path, gitignore: str) -> None:
    _build_repo(tmp_path)
    (tmp_path / ".gitignore").write_text(gitignore, encoding="utf-8")
    findings = _run(tmp_path)
    assert [f.rule for f in findings] == [_BUILD_RULE]
    assert findings[0].location.replace("\\", "/") == "dist/assets/index-0.js.map"


@pytest.mark.parametrize("gitignore", ["dist/\n", "dist\n", "/dist/\n", "/dist\n", "*.map\n", "dist/**\n"])
def test_build_output_folder_or_map_ignore_stays_silent(tmp_path: Path, gitignore: str) -> None:
    _build_repo(tmp_path)
    (tmp_path / ".gitignore").write_text(gitignore, encoding="utf-8")
    assert _run(tmp_path) == []


def test_build_output_nested_gitignore_inside_dist_is_silent(tmp_path: Path) -> None:
    _build_repo(tmp_path)
    (tmp_path / "dist" / ".gitignore").write_text("*\n", encoding="utf-8")
    assert _run(tmp_path) == []


def test_build_output_ignored_folder_with_reinclude_is_still_silent(tmp_path: Path) -> None:
    # git cannot re-include a file inside an excluded directory, so the `!` line does not make the
    # map committed and the folder shortcut stays correct.
    _build_repo(tmp_path)
    (tmp_path / ".gitignore").write_text("dist/\n!dist/assets/index-0.js.map\n", encoding="utf-8")
    assert _run(tmp_path) == []


# --- #1251 review M-2: a capped scope with no finding of its own is always disclosed ----------


def _filler(directory: Path, count: int, prefix: str = "f") -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for i in range(count):
        (directory / f"{prefix}{i}.txt").write_text("x", encoding="utf-8")


def test_build_output_capped_mapless_folder_is_disclosed_next_to_a_map_in_another(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentsec.guards import vite_sourcemap_prod as mod

    monkeypatch.setattr(mod, "_BUILD_MAX_FILES", 3)
    _build_repo(tmp_path / "apps" / "a")  # 2 files: under the cap, one map
    (tmp_path / "apps" / "b").mkdir(parents=True)
    _filler(tmp_path / "apps" / "b" / "dist", 6)  # over the cap, no map in the part read
    findings = _run(tmp_path)
    assert [f.rule for f in findings] == [_BUILD_RULE, _TRUNC_RULE]
    build, trunc = findings
    assert build.location.replace("\\", "/") == "apps/a/dist/assets/index-0.js.map"
    assert "more maps may exist" not in build.message  # apps/a/dist itself was not capped
    assert trunc.severity == "info"
    assert trunc.location.replace("\\", "/") == "apps/b/dist"
    assert "`apps/b/dist`" in trunc.message.replace("\\", "/")
    assert "apps/a/dist" not in trunc.message.replace("\\", "/")


def test_build_output_listing_cap_is_disclosed_even_when_a_map_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentsec.guards import vite_sourcemap_prod as mod

    monkeypatch.setattr(mod, "_BUILD_MAX_DIRS_LISTED", 2)
    _build_repo(tmp_path)  # dist/ at the root is found in the first listing
    for i in range(6):
        (tmp_path / f"pkg{i}").mkdir()
    findings = _run(tmp_path)
    assert [f.rule for f in findings] == [_BUILD_RULE, _TRUNC_RULE]
    assert findings[1].location == "."
    assert "listing 2 folders" in findings[1].message


def test_build_output_capped_folder_with_a_map_and_clean_sibling_adds_no_truncation_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # FP-bait for the widening: the capped folder's note rides on its own finding, and an uncapped
    # map-less sibling is a clean scan, so no extra info finding appears.
    from agentsec.guards import vite_sourcemap_prod as mod

    monkeypatch.setattr(mod, "_BUILD_MAX_FILES", 3)
    _build_repo(tmp_path / "apps" / "a")
    _filler(tmp_path / "apps" / "a" / "dist" / "assets", 5, prefix="z")  # sorted after the map
    (tmp_path / "apps" / "b").mkdir(parents=True)
    _filler(tmp_path / "apps" / "b" / "dist", 2)  # under the cap, no map
    findings = _run(tmp_path)
    assert [f.rule for f in findings] == [_BUILD_RULE]
    assert "more maps may exist" in findings[0].message


def test_build_output_two_uncapped_folders_add_no_truncation_finding(tmp_path: Path) -> None:
    _build_repo(tmp_path / "apps" / "a")
    (tmp_path / "apps" / "b").mkdir(parents=True)
    _filler(tmp_path / "apps" / "b" / "dist", 4)
    assert [f.rule for f in _run(tmp_path)] == [_BUILD_RULE]
