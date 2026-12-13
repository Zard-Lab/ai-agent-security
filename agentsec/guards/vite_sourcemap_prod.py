"""Guard: production source maps shipped to browsers, Vite plus Next.js, webpack, Angular, CRA (OWASP:A05).

When a front-end build is configured to emit source maps for the production bundle, the
compiled JavaScript ships with a matching `.map` file (or an embedded Data URL) that
reconstructs the original TypeScript/JSX source. Anyone who can load the deployed app can
read the application source in their browser DevTools, including internal API routes,
business logic, internal identifiers, and any secrets accidentally hard-coded in the frontend.

The guard started as a Vite check and keeps its original rule id for the Vite `true` /
`"inline"` finding, so existing exceptions and pragmas keep working. Every other stack is a
further RULE on the same guard. Each rule is gated inside `run()` on its stack feature, and
`applies()` is the union of those features:

- `vite-sourcemap-prod/build-sourcemap-true` (medium, `frontend`): `sourcemap: true` or
  `"inline"` in a `vite.config.*` outside the dev-only `server:` block. Unchanged.
- `vite-sourcemap-prod/vite-hidden-sourcemap` (low, `frontend`): `sourcemap: "hidden"` in a
  Vite config outside `server:`. Hidden drops the `sourceMappingURL` comment but still writes
  the `.map` files into the build output, so they are one misconfigured static host away from
  public.
- `vite-sourcemap-prod/next-production-browser-sourcemaps` (medium, `nextjs`):
  `productionBrowserSourceMaps: true` in `next.config.{js,mjs,ts,cjs}`.
- `vite-sourcemap-prod/webpack-devtool-sourcemap` (medium, low for `nosources-*`, `webpack`):
  a literal `devtool` that emits a source map in a production-capable webpack config
  (`webpack.config.*`, `webpack.prod*`, `webpack.production*`). `devtool: false`, the `eval-*`
  dev forms, `webpack.dev*` configs and `mode: 'development'` configs are silent.
- `vite-sourcemap-prod/angular-production-sourcemap` (medium, low when `hidden`, `angular`):
  `sourceMap` resolving to true (or `{scripts: true}`) for `configurations.production` of an
  `angular.json` build target, taking the target's `options` value when production does not
  override it.
- `vite-sourcemap-prod/cra-sourcemap-default-on` (low, `frontend`): a `react-scripts` /
  `craco` build in `package.json` where no build script, `.env*` file, Dockerfile or CI file
  sets `GENERATE_SOURCEMAP=false` (Create React App emits maps by default).

- `vite-sourcemap-prod/committed-sourcemap-in-build-output` (low, any of the stacks above): a
  `*.js.map`, `*.mjs.map`, `*.cjs.map` or `*.css.map` file in a `dist/` or `build/` folder that no
  `.gitignore` covers, so it is committed (or one `git add` from it). The shared walker skips build
  output, so this rule makes its own bounded look: only `dist/` and `build/` folders at the repo root
  or up to two levels down, at most 200 folders listed and 2000 files per build folder, and only the
  first 64 KiB of a map is read to confirm it is a source map. One finding per build folder.
- `vite-sourcemap-prod/build-output-scan-truncated` (info): the folder listing cap was hit, or a
  build folder hit its file cap without yielding a map, so that part of the scan is incomplete and
  says so, even when another build folder did yield a finding. A capped folder that DID yield a map
  carries the note on its own finding instead. A truncated scan never reads as a clean one.

**Not detected:** a build config that itself sits under `dist/` or `build/` (for example the legacy
`build/webpack.prod.conf.js`), a `.map` with another name, and any value that is not a literal in
the config (an environment variable, a ternary, a computed option).

**Suppress:** `# security: allow-vite-sourcemap` (written as a comment, `//` in JS/TS configs)
anywhere in the config file silences every rule for that file; for `angular.json` and
`package.json` the phrase is matched in the raw text because JSON has no comment grammar.
Use only after confirming the sourcemaps are intentionally exposed (e.g. an open-source
project, a purely public app with no confidential logic).

**Why MEDIUM?** Sourcemaps in production don't directly enable remote code execution,
but they substantially lower the bar for reverse-engineering proprietary logic, mounting
targeted XSS payloads, or discovering additional attack surface. OWASP A05 (Security
Misconfiguration) is the closest match, and CWE-540 (source code in a deployed artifact) names
the weakness for the new rules.

**Checklist item:** `5-vite-sourcemaps-not-in-prod` (§5 - Frontend Hardening), still partial.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.walk import DEFAULT_EXCLUDE_DIRS, is_gitignored

from .base import (
    CanaryPlant,
    Guard,
    comment_dialect_for,
    is_nonproduct_path,
    iter_files_named,
    js_anchor_is_code,
    pragma_present,
    read,
    read_bytes_prefix,
    rel,
    strip_hash_comments,
    strip_js_comments,
)

_PRAGMA = "security: allow-vite-sourcemap"

_STANDARDS = ["OWASP:A05"]
# The rules added beyond the original Vite one also cite CWE-540 (sensitive information in
# source code shipped in a deployed artifact). The original rule keeps its mapping unchanged.
_NEW_RULE_STANDARDS = ["OWASP:A05", "CWE-540"]

_RULE_VITE = "vite-sourcemap-prod/build-sourcemap-true"
_RULE_VITE_HIDDEN = "vite-sourcemap-prod/vite-hidden-sourcemap"
_RULE_NEXT = "vite-sourcemap-prod/next-production-browser-sourcemaps"
_RULE_WEBPACK = "vite-sourcemap-prod/webpack-devtool-sourcemap"
_RULE_ANGULAR = "vite-sourcemap-prod/angular-production-sourcemap"
_RULE_CRA = "vite-sourcemap-prod/cra-sourcemap-default-on"
_RULE_BUILD_MAP = "vite-sourcemap-prod/committed-sourcemap-in-build-output"
_RULE_BUILD_TRUNCATED = "vite-sourcemap-prod/build-output-scan-truncated"

# Bounds for the build-output look. The shared walker never enters dist/ or build/, so this rule
# walks them itself and must not let a huge or hostile build folder slow the audit.
_BUILD_DIR_NAMES = frozenset({"dist", "build"})
_BUILD_MAP_SUFFIXES = (".js.map", ".mjs.map", ".cjs.map", ".css.map")
_BUILD_DISCOVERY_DEPTH = 2  # build folders at the repo root or up to two folders down
_BUILD_MAX_DIRS_LISTED = 200  # folders listed while looking for build folders
_BUILD_MAX_FILES = 2000  # files looked at inside one build folder
_BUILD_MAP_PREFIX_BYTES = 64 * 1024  # bytes read of a candidate map to confirm its shape
_BUILD_PRAGMA_CONFIGS = ("vite.config.*", "webpack.config.*", "package.json")

# Matches lines like:  sourcemap: true   "sourcemap": true   sourcemap: 'inline'
_SOURCEMAP_LINE = re.compile(
    r"""["']?sourcemap["']?\s*:\s*(?:true|["']inline["'])""",
    re.IGNORECASE,
)

# `sourcemap: "hidden"`, the key either bare or quoted with a MATCHING quote pair so a quoted key's
# opening quote is the anchor (a string literal that merely contains the text starts mid-string).
_HIDDEN_LINE = re.compile(
    r"""(?:(?P<q>["'])sourcemap(?P=q)|sourcemap)\s*:\s*(?P<v>["'])hidden(?P=v)""",
    re.IGNORECASE,
)

# next.config.*: `productionBrowserSourceMaps: true` (or an assignment to the property). The value
# must be the literal `true`, so an env-driven or ternary value never matches.
_NEXT_CONFIG_NAMES = ("next.config.js", "next.config.mjs", "next.config.ts", "next.config.cjs")
_NEXT_PBSM = re.compile(
    r"""(?:(?P<q>["'])productionBrowserSourceMaps(?P=q)|\bproductionBrowserSourceMaps)"""
    r"""(?:\s*:\s*|\s*=(?![=>])\s*)true\b"""
)

# webpack config files that can build for production: `webpack.config.*`, `webpack.<x>.config.*`,
# `webpack.prod*` and `webpack.production*`. A dev/test/local segment anywhere in the name opts it out.
_WEBPACK_FILE = re.compile(r"^webpack(?:\.[\w-]+)*\.(?:js|cjs|mjs|ts|cts|mts)$")
_WEBPACK_DEV_SEGMENTS = frozenset({"dev", "development", "local", "test", "tests", "e2e"})
_WEBPACK_DEVTOOL = re.compile(
    r"""(?:(?P<q>["'])devtool(?P=q)|\bdevtool)\s*:\s*(?P<v>["'`])(?P<val>[^"'`\n]*)(?P=v)"""
)
# Production-leaking devtool values: `[inline-|hidden-][nosources-][cheap-][module-]source-map`.
# `eval*` forms are dev-only (no `.map` file) and never match.
_WEBPACK_SOURCE_MAP = re.compile(r"^(?:inline-|hidden-)?(?:nosources-)?(?:cheap-)?(?:module-)?source-map$")
_MODE_DEVELOPMENT = re.compile(r"""\bmode\s*:\s*["'`]development["'`]""")
_MODE_PRODUCTION = re.compile(r"""\bmode\s*:\s*["'`]production["'`]""")

# Create React App: a build script that invokes react-scripts/craco/react-app-rewired, and the
# switch that turns its default-on source maps off.
_CRA_BUILD_CMD = re.compile(r"\b(?:react-scripts|craco|react-app-rewired)\s+build\b")
_CRA_BUILD_SCRIPT_NAME = re.compile(r"^(?:pre|post)?build(?:[:_-].*)?$")
# The env files `react-scripts build` reads. `.env.development` and `.env.test` are for `start` and
# `test`, and `.env.example` is never loaded, so none of them can switch the production maps off.
_CRA_BUILD_ENV_FILES = frozenset({".env", ".env.local", ".env.production", ".env.production.local"})
_GENERATE_SOURCEMAP_OFF = re.compile(r"""\bGENERATE_SOURCEMAP\s*[=:]\s*["']?false\b""", re.IGNORECASE)

_VITE_CONFIG_NAMES = ("vite.config.js", "vite.config.ts", "vite.config.mts", "vite.config.mjs")

# The identifier naming the `{` block a `sourcemap:` key lives in (`build: {` / `"build": {` -> "build").
_NAME_BEFORE_BRACE = re.compile(r"""["']?(\w+)["']?\s*[:=]\s*$""")


def _block_stack_at(text: str) -> list[str]:
    """Names of the blocks whose `{` is still open at the end of `text`.

    A best-effort brace tracker (skips string literals and // and /* */ comments) so we
    can tell whether a `sourcemap: true` sits inside the dev-only `server:` block (safe)
    or the production `build:` block / top level (unsafe). Each `{` pushes the identifier
    that named it, or "" for an anonymous brace, so the stack top is the innermost block.
    """
    stack: list[str] = []
    i, n = 0, len(text)
    while i < n:
        two = text[i : i + 2]
        if two == "//":
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if two == "/*":
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        ch = text[i]
        if ch in "\"'`":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        if ch == "{":
            # Bounded window: searching the whole `text[:i]` prefix per `{` (slice copy +
            # `$`-anchored scan) is O(n²) on a hostile brace-heavy file (issue #419). The
            # naming identifier sits immediately before its `{` in any real config; 200
            # chars is generous headroom for whitespace/newlines.
            m = _NAME_BEFORE_BRACE.search(text[max(0, i - 200) : i])
            stack.append(m.group(1) if m else "")
        elif ch == "}" and stack:
            stack.pop()
        i += 1
    return stack


class ViteSourcemapProdGuard(Guard):
    id = "vite-sourcemap-prod"
    title = "Production source maps enabled (Vite, Next.js, webpack, Angular, Create React App) - exposes source to production users"
    area = "Build pipeline"

    # vite.config.js: sourcemap: true in build block (not server block) ->
    # fires vite-sourcemap-prod.
    canary_plant = CanaryPlant(
        files={
            "vite.config.js": (
                "import { defineConfig } from 'vite'\n"
                "import react from '@vitejs/plugin-react'\n"
                "\n"
                "export default defineConfig({\n"
                "    plugins: [react()],\n"
                "    build: {\n"
                "        sourcemap: true,\n"
                "    },\n"
                "})\n"
            ),
        },
        expects=frozenset({"vite-sourcemap-prod/build-sourcemap-true"}),
    )

    # Each rule is gated on its own stack feature inside run(); applies() is the union so the guard
    # is reported as skipped only when none of those stacks is present.
    def applies(self, profile: StackProfile) -> bool:
        feats = profile.features
        return bool(feats & {"frontend", "nextjs", "webpack", "angular"})

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        feats = profile.features
        out: list[Finding] = []
        if "frontend" in feats:
            for cfg in self._find_configs(root):
                text = read(cfg)
                if pragma_present(_PRAGMA, text, dialect=comment_dialect_for(cfg)):
                    continue
                # The original rule has never skipped non-product paths and keeps that; the rule
                # added later honours them.
                scan_hidden = not is_nonproduct_path(rel(root, cfg), profile.archive_segments)
                out.extend(self._check_file(root, cfg, text, scan_hidden=scan_hidden))
            out.extend(self._check_cra(root, profile))
        if "nextjs" in feats:
            out.extend(self._check_next(root, profile))
        if "webpack" in feats:
            out.extend(self._check_webpack(root, profile))
        if "angular" in feats:
            out.extend(self._check_angular(root, profile))
        out.extend(self._check_build_output(root, profile))
        return out

    def _find_configs(self, root: Path) -> list[Path]:
        found: list[Path] = []
        for p in iter_files_named(root, "vite.config.*"):
            if p.name in _VITE_CONFIG_NAMES:
                found.append(p)
        return found

    def _check_file(self, root: Path, cfg: Path, text: str, *, scan_hidden: bool = True) -> list[Finding]:
        out: list[Finding] = []
        lines = text.splitlines()
        # Comment-blanked view (layout preserving) so a match inside a `/* */` block or a trailing
        # `//` comment is not a setting. Strings are kept: the original rule matches on them as before.
        code_lines = strip_js_comments(text).splitlines()
        if len(code_lines) != len(lines):  # layout drift: fall back to the raw lines, never drop a scan
            code_lines = lines
        mask_lines = strip_js_comments(text, strip_strings=True).splitlines()
        if len(mask_lines) != len(lines):
            mask_lines = code_lines
        for lineno, line in enumerate(lines, 1):
            # Skip commented-out lines (both // and # style).
            stripped = line.lstrip()
            if stripped.startswith("//") or stripped.startswith("#"):
                continue
            code = code_lines[lineno - 1]
            m = _SOURCEMAP_LINE.search(code)
            hidden = False
            if not m:
                if not scan_hidden:
                    continue
                m = _HIDDEN_LINE.search(code)
                if not m or not js_anchor_is_code(code, mask_lines[lineno - 1], m.start()):
                    continue
                hidden = True
            # Suppress only when the sourcemap key is inside the dev-only `server:` block;
            # `build:` / top-level sourcemaps ship to production and must fire.
            prefix = "\n".join(lines[: lineno - 1]) + "\n" + line[: m.start()]
            stack = _block_stack_at(prefix)
            if stack and stack[-1].lower() == "server":
                continue
            location = f"{rel(root, cfg)}:{lineno}"
            if hidden:
                out.append(Finding(
                    check_id=self.id,
                    severity="low",
                    title="Vite hidden sourcemaps still written to the production build output",
                    location=location,
                    message=(
                        "`sourcemap: \"hidden\"` outside the `server:` block makes Vite emit the "
                        ".map files into the build output without the `sourceMappingURL` comment. "
                        "The source is not advertised to the browser, but the maps sit next to the "
                        "bundles, so a static host or CDN that serves the whole output directory "
                        "publishes the original source."
                    ),
                    remediation=(
                        "Keep `sourcemap: \"hidden\"` only if the .map files are uploaded to an "
                        "error-monitoring service and deleted from the deployed directory (or "
                        "blocked by the host) at deploy time. Otherwise set `sourcemap: false`. "
                        "Suppress with `# security: allow-vite-sourcemap` only if the maps are "
                        "intentionally public."
                    ),
                    rule=_RULE_VITE_HIDDEN,
                    standards=list(_NEW_RULE_STANDARDS),
                ))
                continue
            out.append(Finding(
                check_id=self.id,
                severity="medium",
                title="Vite build sourcemaps enabled in production",
                location=location,
                message=(
                    "A `sourcemap: true` or `sourcemap: \"inline\"` setting outside the "
                    "`server:` block causes Vite to bundle source maps into the production "
                    "build. Any user who can load the deployed app can reconstruct the full "
                    "original TypeScript/JSX source — including internal API routes, business "
                    "logic, and any accidentally hard-coded secrets — directly in browser DevTools."
                ),
                remediation=(
                    "Remove `sourcemap: true` from the `build:` block (or top-level config) "
                    "in your vite.config file. If you need sourcemaps for error tracking in "
                    "production, upload them to your error-monitoring service (Sentry, Datadog) "
                    "at deploy time and keep them off the public CDN. "
                    "Suppress with `# security: allow-vite-sourcemap` only if sourcemaps are "
                    "intentionally public (e.g. an open-source app with no confidential logic)."
                ),
                rule=_RULE_VITE,
                standards=list(_STANDARDS),
            ))
        return out

    # --- Next.js -------------------------------------------------------------------------------

    def _check_next(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for cfg in iter_files_named(root, "next.config.*"):
            if cfg.name not in _NEXT_CONFIG_NAMES:
                continue
            text = read(cfg)
            if pragma_present(_PRAGMA, text, dialect=comment_dialect_for(cfg)):
                continue
            location_rel = rel(root, cfg)
            if is_nonproduct_path(location_rel, profile.archive_segments):
                continue
            for _m, lineno in _live_matches(_NEXT_PBSM, text):
                out.append(Finding(
                    check_id=self.id,
                    severity="medium",
                    title="Next.js production browser source maps enabled",
                    location=f"{location_rel}:{lineno}",
                    message=(
                        "`productionBrowserSourceMaps: true` in the Next.js config makes `next build` "
                        "publish a .map file next to every client bundle under `/_next/static`. Anyone "
                        "who can load the deployed app can reconstruct the original TypeScript/JSX "
                        "source, including internal API routes and any hard-coded secrets."
                    ),
                    remediation=(
                        "Remove `productionBrowserSourceMaps: true` (the default is false). To keep maps "
                        "for error tracking, upload them to your monitoring service at deploy time and "
                        "do not serve them from the public host. Suppress with "
                        "`// security: allow-vite-sourcemap` only if the source is intentionally public."
                    ),
                    rule=_RULE_NEXT,
                    standards=list(_NEW_RULE_STANDARDS),
                ))
        return out

    # --- webpack -------------------------------------------------------------------------------

    @staticmethod
    def _is_prod_webpack_name(name: str) -> bool:
        if not _WEBPACK_FILE.match(name):
            return False
        segments = name.split(".")[1:-1]
        if not segments or any(seg.lower() in _WEBPACK_DEV_SEGMENTS for seg in segments):
            return False
        return any(seg == "config" or seg.startswith("prod") for seg in segments)

    def _check_webpack(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for cfg in iter_files_named(root, "webpack.*"):
            if not self._is_prod_webpack_name(cfg.name):
                continue
            text = read(cfg)
            if pragma_present(_PRAGMA, text, dialect=comment_dialect_for(cfg)):
                continue
            location_rel = rel(root, cfg)
            if is_nonproduct_path(location_rel, profile.archive_segments):
                continue
            code = strip_js_comments(text)
            if _MODE_DEVELOPMENT.search(code) and not _MODE_PRODUCTION.search(code):
                continue  # a development-mode config: its devtool never builds production
            for m, lineno in _live_matches(_WEBPACK_DEVTOOL, text):
                value = m.group("val").strip().lower()
                if not _WEBPACK_SOURCE_MAP.match(value):
                    continue  # eval-* (dev-only) or any non-source-map value
                nosources = "nosources" in value
                detail = (
                    "The `nosources` form omits the original source text, so only file names and "
                    "line mappings are exposed."
                    if nosources
                    else "Anyone who can fetch the .map files (or read an inline map) can "
                    "reconstruct the original source, including internal routes and any "
                    "hard-coded secrets."
                )
                out.append(Finding(
                    check_id=self.id,
                    severity="low" if nosources else "medium",
                    title="webpack devtool emits source maps in a production config",
                    location=f"{location_rel}:{lineno}",
                    message=(
                        f"`devtool: \"{value}\"` in a production-capable webpack config makes the build "
                        f"write source maps for the bundles. {detail}"
                    ),
                    remediation=(
                        "Set `devtool: false` for production builds (or select it from the build mode). "
                        "To keep maps for error tracking, upload them to your monitoring service at "
                        "deploy time and keep them off the public host. Suppress with "
                        "`// security: allow-vite-sourcemap` only if the source is intentionally public."
                    ),
                    rule=_RULE_WEBPACK,
                    standards=list(_NEW_RULE_STANDARDS),
                ))
        return out

    # --- Angular -------------------------------------------------------------------------------

    def _check_angular(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for cfg in iter_files_named(root, "angular.json"):
            text = read(cfg)
            if pragma_present(_PRAGMA, text, dialect=comment_dialect_for(cfg)):
                continue
            location_rel = rel(root, cfg)
            if is_nonproduct_path(location_rel, profile.archive_segments):
                continue
            doc = _load_json(text)
            projects = doc.get("projects") if isinstance(doc, dict) else None
            if not isinstance(projects, dict):
                continue  # invalid or unrecognised JSON: stay silent rather than guess
            lines = text.splitlines()
            cursor = 0
            for pname, project in projects.items():
                if not isinstance(project, dict):
                    continue
                # Every target of a project is placed from that project's own key, so a second build
                # target is not searched for past its own project; only the next project advances.
                project_start = _project_line(lines, str(pname), cursor)
                cursor = project_start + 1
                search_from = project_start  # moves past each placed target of this project
                targets = project.get("architect") or project.get("targets")
                if not isinstance(targets, dict):
                    continue
                for tname, target in targets.items():
                    if not _is_angular_build_target(tname, target):
                        continue
                    state = _angular_prod_sourcemap(target)
                    if state is None:
                        continue
                    hidden, overridden = state
                    lineno = _angular_line(lines, overridden, search_from)
                    search_from = lineno
                    detail = (
                        " (hidden maps are not referenced from the bundle but are still emitted)."
                        if hidden
                        else ". Anyone who can load the deployed app can reconstruct the original "
                        "TypeScript source, including internal routes and any hard-coded secrets."
                    )
                    out.append(Finding(
                        check_id=self.id,
                        severity="low" if hidden else "medium",
                        title="Angular production build emits source maps",
                        location=f"{location_rel}:{lineno}",
                        message=(
                            f"Project `{pname}`: the production configuration of the `{tname}` target "
                            "resolves `sourceMap` to true for scripts, so `ng build` writes .map files "
                            f"for the production bundles{detail}"
                        ),
                        remediation=(
                            "Set `\"sourceMap\": false` in `configurations.production` (the Angular CLI "
                            "default for production). To keep maps for error tracking, upload them to your "
                            "monitoring service at deploy time and keep them off the public host. Suppress "
                            "with `// security: allow-vite-sourcemap` only if the source is intentionally "
                            "public."
                        ),
                        rule=_RULE_ANGULAR,
                        standards=list(_NEW_RULE_STANDARDS),
                    ))
        return out

    # --- Create React App ----------------------------------------------------------------------

    def _check_build_output(self, root: Path, profile: StackProfile) -> list[Finding]:
        """Bounded look inside `dist/` and `build/` for source maps no `.gitignore` covers."""
        build_dirs, dirs_capped = _find_build_dirs(root)
        if self._build_pragma(root, build_dirs):
            return []
        out: list[Finding] = []
        # Build folders whose file cap was hit and that produced no finding of their own: each is a
        # scope the report would otherwise read as clean, so each is named in the truncation note.
        capped_without_map: list[str] = []
        for bdir in build_dirs:
            # Only the FOLDER being ignored as a directory (`dist/`, `/dist`) proves nothing in it is
            # committed: git cannot re-include a file inside an excluded directory. A narrower rule
            # (`dist/*.map`, `*.map` with a `!` re-include) is answered per map below.
            if is_gitignored(root, bdir, is_dir=True):
                continue
            maps, files_capped = _collect_build_maps(bdir)
            kept = [
                (m, embeds) for m, embeds in maps
                if not is_nonproduct_path(rel(root, m), profile.archive_segments)
                and not is_gitignored(root, m)
            ]
            if not kept:
                if files_capped:
                    capped_without_map.append(rel(root, bdir))
                continue
            first, _ = kept[0]
            embeds_source = any(e for _, e in kept)
            note = (
                f" The scan of `{rel(root, bdir)}` stopped at {_BUILD_MAX_FILES} files, so more maps may exist."
                if files_capped else ""
            )
            out.append(Finding(
                check_id=self.id,
                severity="low",
                title="Source map committed in build output",
                location=rel(root, first),
                message=(
                    f"{len(kept)} source map file(s) under `{rel(root, bdir)}` are not covered by any "
                    ".gitignore, first one shown. A `.map` file reconstructs the original source"
                    + (" (this one embeds `sourcesContent`, the full text)" if embeds_source else "")
                    + ", so serving it publishes the application code." + note
                ),
                remediation=(
                    "Add the build folder to .gitignore and remove the maps from version control "
                    "(`git rm -r --cached`), then build for production without maps or upload them to "
                    "your error tracker at deploy time instead of serving them. Suppress with "
                    "`security: allow-vite-sourcemap` in the project's vite config or package.json "
                    "only if the source is intentionally public."
                ),
                rule=_RULE_BUILD_MAP,
                standards=list(_NEW_RULE_STANDARDS),
            ))
        # Disclose every capped scope that has no finding of its own, even when another build folder
        # did yield a map: the listing cap leaves unlisted folders unseen, and a capped folder with no
        # map in the part read is not a clean folder. A capped folder that DID yield a map carries the
        # note on its own finding above.
        if dirs_capped or capped_without_map:
            parts: list[str] = []
            if dirs_capped:
                parts.append(
                    f"the search for build folders stopped after listing {_BUILD_MAX_DIRS_LISTED} folders, "
                    "so build folders past that point were not looked at"
                )
            if capped_without_map:
                names = ", ".join(f"`{d}`" for d in capped_without_map)
                parts.append(
                    f"the scan of {names} stopped at {_BUILD_MAX_FILES} files per build folder with no "
                    "committed source map in the part read"
                )
            out.append(Finding(
                check_id=self.id,
                severity="info",
                title="Build-output source map scan was cut short",
                location=capped_without_map[0] if capped_without_map and not dirs_capped else ".",
                message=(
                    "The look inside `dist/` and `build/` folders hit its limits: "
                    + "; ".join(parts)
                    + ". Nothing is reported for the part that was not read, which is not the same as no "
                    "committed source map existing there."
                ),
                remediation=(
                    "Check the build folders by hand (`git ls-files | grep -E '\\.(js|css)\\.map$'`) "
                    "and make sure `dist/` and `build/` are in .gitignore."
                ),
                rule=_RULE_BUILD_TRUNCATED,
                standards=list(_NEW_RULE_STANDARDS),
            ))
        return out

    def _build_pragma(self, root: Path, build_dirs: list[Path]) -> bool:
        """The pragma in a vite/webpack config or package.json next to a build folder, or in any
        vite config in the repo, silences the build-output rule."""
        homes = {root, *(b.parent for b in build_dirs)}
        for home in sorted(homes):
            for cfg in iter_files_named(home, *_BUILD_PRAGMA_CONFIGS):
                if cfg.parent != home:
                    continue
                if pragma_present(_PRAGMA, read(cfg), dialect=comment_dialect_for(cfg)):
                    return True
        return any(
            pragma_present(_PRAGMA, read(cfg), dialect=comment_dialect_for(cfg))
            for cfg in self._find_configs(root)
        )

    def _check_cra(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        repo_mitigated: bool | None = None  # lazy: only computed when a candidate shows up
        for pkg in iter_files_named(root, "package.json"):
            text = read(pkg)
            if "react-scripts" not in text:
                continue
            if pragma_present(_PRAGMA, text, dialect=comment_dialect_for(pkg)):
                continue
            location_rel = rel(root, pkg)
            if is_nonproduct_path(location_rel, profile.archive_segments):
                continue
            doc = _load_json(text)
            if not isinstance(doc, dict):
                continue
            deps: set[str] = set()
            for section in ("dependencies", "devDependencies"):
                block = doc.get(section)
                if isinstance(block, dict):
                    deps.update(str(k) for k in block)
            if "react-scripts" not in deps:
                continue
            scripts = doc.get("scripts")
            build_scripts = (
                [v for k, v in scripts.items() if isinstance(v, str) and _CRA_BUILD_SCRIPT_NAME.match(str(k))]
                if isinstance(scripts, dict)
                else []
            )
            if not any(_CRA_BUILD_CMD.search(v) for v in build_scripts):
                continue  # react-scripts is present but nothing builds with it (e.g. test runner only)
            if any(_GENERATE_SOURCEMAP_OFF.search(v) for v in build_scripts):
                continue
            if any(
                _GENERATE_SOURCEMAP_OFF.search(strip_hash_comments(read(env)))
                for env in iter_files_named(root, ".env*", respect_gitignore=False)
                if env.parent == pkg.parent and env.name in _CRA_BUILD_ENV_FILES
            ):
                continue
            if repo_mitigated is None:
                repo_mitigated = _repo_sets_generate_sourcemap_off(root)
            if repo_mitigated:
                continue
            lineno = next((i for i, ln in enumerate(text.splitlines(), 1) if '"react-scripts"' in ln), 1)
            out.append(Finding(
                check_id=self.id,
                severity="low",
                title="Create React App build ships source maps by default",
                location=f"{location_rel}:{lineno}",
                message=(
                    "This package builds with Create React App (`react-scripts`), which writes source "
                    "maps for the production bundle unless `GENERATE_SOURCEMAP=false` is set, and no "
                    "build script, `.env*` file, Dockerfile or CI file in the repository sets it. The "
                    ".map files in `build/static/js` let anyone who can load the app read the original "
                    "source."
                ),
                remediation=(
                    "Build with `GENERATE_SOURCEMAP=false` (for example "
                    "`\"build\": \"cross-env GENERATE_SOURCEMAP=false react-scripts build\"` or a line in "
                    ".env.production). If you need maps for error tracking, upload them at deploy time "
                    "and keep them off the public host. Suppress with `security: allow-vite-sourcemap` "
                    "in package.json only if the source is intentionally public."
                ),
                rule=_RULE_CRA,
                standards=list(_NEW_RULE_STANDARDS),
            ))
        return out


def _find_build_dirs(root: Path) -> tuple[list[Path], bool]:
    """`dist/` and `build/` folders at the repo root or up to `_BUILD_DISCOVERY_DEPTH` folders down.

    Returns the folders (sorted) and whether the folder listing hit its cap. Symlinks, hidden
    folders and vendored folders (`node_modules` and the like) are never entered."""
    found: list[Path] = []
    listed = 0
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        directory, depth = stack.pop()
        if listed >= _BUILD_MAX_DIRS_LISTED:
            return sorted(found), True
        listed += 1
        try:
            entries = sorted(directory.iterdir())
        except OSError:
            continue
        for e in entries:
            try:
                if e.is_symlink() or not e.is_dir():
                    continue
            except OSError:
                continue
            if e.name in _BUILD_DIR_NAMES:
                found.append(e)
            elif depth < _BUILD_DISCOVERY_DEPTH and not e.name.startswith(".") and e.name not in DEFAULT_EXCLUDE_DIRS:
                stack.append((e, depth + 1))
    return sorted(found), False


def _collect_build_maps(bdir: Path) -> tuple[list[tuple[Path, bool]], bool]:
    """Source maps under one build folder as `(path, embeds_sourcesContent)`, plus whether the
    `_BUILD_MAX_FILES` file cap stopped the look. Symlinks are never followed."""
    maps: list[tuple[Path, bool]] = []
    seen = 0
    stack = [bdir]
    while stack:
        directory = stack.pop()
        try:
            entries = sorted(directory.iterdir())
        except OSError:
            continue
        for e in entries:
            try:
                if e.is_symlink():
                    continue
                if e.is_dir():
                    if e.name != "node_modules":
                        stack.append(e)
                    continue
            except OSError:
                continue
            seen += 1
            if seen > _BUILD_MAX_FILES:
                maps.sort()
                return maps, True
            if not e.name.endswith(_BUILD_MAP_SUFFIXES):
                continue
            try:
                head, _more = read_bytes_prefix(e, _BUILD_MAP_PREFIX_BYTES)
            except OSError:
                continue
            if b'"version"' in head and (b'"sources"' in head or b'"mappings"' in head):
                maps.append((e, b'"sourcesContent"' in head))
    maps.sort()
    return maps, False


def _live_matches(pattern: re.Pattern[str], text: str) -> list[tuple[re.Match[str], int]]:
    """`(match, 1-based line)` for each `pattern` hit in the comment-blanked view of `text` whose
    first character is live code, not the inside of a string literal. Matching runs on the default
    view (comments blanked, strings kept) so a quoted VALUE is visible; the anchor is checked against
    the string-blanked view."""
    code = strip_js_comments(text)
    mask = strip_js_comments(text, strip_strings=True)
    hits: list[tuple[re.Match[str], int]] = []
    for m in pattern.finditer(code):
        if js_anchor_is_code(code, mask, m.start()):
            hits.append((m, code.count("\n", 0, m.start()) + 1))
    return hits


def _load_json(text: str) -> object:
    """Parse a JSON config; `angular.json` may carry comments, so retry on the comment-blanked text.
    Anything unparseable is None (callers stay silent), never an exception."""
    for candidate in (text, strip_js_comments(text)):
        try:
            return json.loads(candidate)
        except ValueError:
            continue
    return None


_ANGULAR_BUILDER_SUFFIXES = frozenset({"browser", "application", "browser-esbuild"})


def _is_angular_build_target(name: object, target: object) -> bool:
    if not isinstance(target, dict):
        return False
    builder = target.get("builder")
    if isinstance(builder, str) and builder.rsplit(":", 1)[-1] in _ANGULAR_BUILDER_SUFFIXES:
        return True
    return name == "build"


def _sourcemap_scripts_on(value: object) -> tuple[bool, bool]:
    """`(scripts_emitted, hidden)` for an Angular `sourceMap` value. `true` is on; an object counts
    only when `scripts` is explicitly true. Anything else (false, missing, a string) is off."""
    if value is True:
        return True, False
    if isinstance(value, dict) and value.get("scripts") is True:
        return True, value.get("hidden") is True
    return False, False


def _angular_prod_sourcemap(target: dict[str, object]) -> tuple[bool, bool] | None:
    """For a build target: `(hidden, production_overrides_it)` when the PRODUCTION configuration
    resolves `sourceMap` to a scripts-on value, else None. The target's `options` value is inherited
    only when `configurations.production` exists and does not set `sourceMap` itself; a target with
    no production configuration is not a production build and stays silent."""
    configs = target.get("configurations")
    prod = configs.get("production") if isinstance(configs, dict) else None
    if not isinstance(prod, dict):
        return None
    overridden = "sourceMap" in prod
    if overridden:
        value = prod["sourceMap"]
    else:
        options = target.get("options")
        value = options.get("sourceMap") if isinstance(options, dict) else None
    on, hidden = _sourcemap_scripts_on(value)
    return (hidden, overridden) if on else None


def _project_line(lines: list[str], project: str, cursor: int) -> int:
    """0-based index of the line holding the `"project":` key at or after `cursor`, else `cursor`."""
    quoted = f'"{project}"'
    return next((i for i in range(cursor, len(lines)) if lines[i].lstrip().startswith(quoted)), cursor)


def _angular_line(lines: list[str], overridden: bool, start: int) -> int:
    """Best-effort 1-based line for the finding: the production `sourceMap` key when production sets
    it, else the production key itself, searched forward from the project's own key at `start`.
    Falls back to the project line when the text cannot be placed (a minified file puts everything
    on one line; the JSON parsed, so this only affects the displayed line)."""
    if start >= len(lines):
        return 1
    prod = next(
        (
            i
            for i in range(start, len(lines))
            if lines[i].lstrip().startswith('"production"') and ":" in lines[i]
        ),
        None,
    )
    if prod is None:
        return start + 1
    if overridden:
        sm = next((i for i in range(prod, len(lines)) if '"sourceMap"' in lines[i]), None)
        if sm is not None:
            return sm + 1
    return prod + 1


def _repo_sets_generate_sourcemap_off(root: Path) -> bool:
    """True when a Dockerfile or YAML file (CI workflow, compose) anywhere in the repo sets
    `GENERATE_SOURCEMAP` to false. Repo-wide on purpose: a CI build step is the usual place."""
    for f in iter_files_named(root, "Dockerfile*", "*.dockerfile", "*.yml", "*.yaml"):
        if _GENERATE_SOURCEMAP_OFF.search(strip_hash_comments(read(f))):
            return True
    return False
