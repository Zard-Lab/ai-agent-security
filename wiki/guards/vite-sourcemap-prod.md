---
type: Guard
title: "vite-sourcemap-prod"
description: "Production source maps enabled (Vite, Next.js, webpack, Angular, Create React App) - exposes source to production users."
timestamp: "2026-12-04T10:00:00+08:00"
guard_id: "vite-sourcemap-prod"
checklist_section: ["5"]
standards: ["OWASP:A05", "CWE-540"]
---

# Production source maps enabled (Vite, Next.js, webpack, Angular, Create React App) - exposes source to production users

## Threat

When a front-end build ships source maps for the production bundle, the compiled JavaScript
is accompanied by a `.map` file (or an embedded Data URL) that reconstructs the original
TypeScript/JSX source. Any user who can load the deployed app can read the application source
in browser DevTools, including internal API routes, business logic, internal identifiers, and
any secrets accidentally hard-coded in the frontend.

This is a Security Misconfiguration (OWASP A05), and the shipped source is the CWE-540
weakness. It does not enable direct code execution, but it substantially lowers the bar for:

- Reverse-engineering proprietary logic and SaaS trade secrets.
- Discovering additional attack surface (hidden endpoints, internal identifiers).
- Crafting targeted XSS payloads using exact variable names and React component trees.
- Exfiltrating any secret or token that was hard-coded in the frontend source.

Sourcemaps in the **dev-server** block (`server: { sourcemap: true }`) are fine: they only
exist locally during development and are never deployed.

The guard began as a Vite check. Other bundlers have the same footgun behind a different
switch, so they are further **rules on this same guard** (one guard, one pragma, one set of
exceptions) rather than sibling guards.

## Rules

Each rule is gated inside `run()` on its own stack feature, and `applies()` is the union
(`frontend`, `nextjs`, `webpack`, `angular`), so the guard is reported as skipped only when none
of those stacks is present. The Vite rules and the Create React App rule need the `frontend`
feature; a repo without it behaves exactly as before.

| Rule id | Severity | Gate | Fires on |
|---|---|---|---|
| `vite-sourcemap-prod/build-sourcemap-true` | medium | `frontend` | `sourcemap: true` or `"inline"` in `vite.config.{js,ts,mjs,mts}` outside a `server:` block (unchanged) |
| `vite-sourcemap-prod/vite-hidden-sourcemap` | low | `frontend` | `sourcemap: "hidden"` in a Vite config outside `server:`. Hidden drops the `sourceMappingURL` comment but still writes the `.map` files into the output directory |
| `vite-sourcemap-prod/next-production-browser-sourcemaps` | medium | `nextjs` | `productionBrowserSourceMaps: true` (key or assignment) in `next.config.{js,mjs,ts,cjs}` |
| `vite-sourcemap-prod/webpack-devtool-sourcemap` | medium, low for `nosources-*` | `webpack` | a literal `devtool` of the `[inline-\|hidden-][nosources-][cheap-][module-]source-map` family in `webpack.config.*`, `webpack.<x>.config.*`, `webpack.prod*` or `webpack.production*` |
| `vite-sourcemap-prod/angular-production-sourcemap` | medium, low when `hidden` | `angular` | `angular.json`: a build target whose `configurations.production` resolves `sourceMap` to `true` or `{"scripts": true}` |
| `vite-sourcemap-prod/cra-sourcemap-default-on` | low | `frontend` | a `package.json` that depends on `react-scripts` and builds with `react-scripts build` / `craco build` / `react-app-rewired build`, with no `GENERATE_SOURCEMAP=false` anywhere reachable |

The original rule keeps its id, title, message, location format and standards mapping
(`OWASP:A05`) byte for byte, so existing baselines, exceptions and pragmas keep matching. The
new rules map to `OWASP:A05` and `CWE-540`.

## Detection design

**Common to every rule.** JS/TS configs are read through a comment-blanked view (`//` and
`/* */`, layout preserved so line numbers stay true), and a match must start in live code, not
inside a string literal. A `# security: allow-vite-sourcemap` pragma written as a comment
silences every rule for that file (`//` in JS/TS, a raw-text match in `angular.json` and
`package.json`, which have no comment grammar). All rules except the original Vite one skip
test, example, fixture and similar non-product paths; the walker already skips `node_modules`.

**Vite.** Files scanned: `vite.config.js`, `.ts`, `.mts`, `.mjs`. For each line outside a comment
the guard matches `sourcemap: true` / `"inline"` (original rule) or `sourcemap: "hidden"` (new
rule), then asks a brace tracker (`_block_stack_at`) whether the innermost enclosing block is
`server:`; if so the setting is dev-only and skipped. The tracker handles quoted keys and
nesting. A setting inside a `/* */` block comment, or after code on a `//` line, is no longer
reported (it used to be for block comments).

**Next.js.** The value must be the literal `true`, so an environment-driven or ternary value never
matches.

**webpack.** Only production-capable file names are read: `webpack.config.*`, `webpack.<x>.config.*`,
`webpack.prod*`, `webpack.production*`. A `dev`, `development`, `local`, `test` or `e2e` segment in
the name opts the file out, as do `webpack.common.*` / `webpack.base.*` (not production by name).
A file whose only `mode` literal is `'development'` is skipped. `devtool` must be a quoted literal
in the source-map family; `false`, every `eval*` form (no `.map` file is written) and any
non-literal value are silent. `nosources-*` maps omit the original source text, hence low.

**Angular.** `angular.json` is parsed as JSON (retrying with comments blanked). For each build
target (`build`, or a `browser` / `application` / `browser-esbuild` builder) the effective
production value is `configurations.production.sourceMap` when production sets it, otherwise the
target's `options.sourceMap`. A target with no `production` configuration is not judged, and the
`development` configuration is never read. An object counts only when `scripts` is explicitly
`true`; `hidden: true` lowers the severity. Invalid JSON is silent. The reported line is the
production `sourceMap` key when present, otherwise the `production` key.

**Create React App.** CRA writes source maps by default. The rule needs `react-scripts` in
`dependencies` or `devDependencies` and a build script (`build`, `prebuild`, `build:*`) that runs
`react-scripts build`, `craco build` or `react-app-rewired build`. It is silent when any build
script, an `.env`, `.env.local`, `.env.production` or `.env.production.local` file next to the
`package.json` (the files `react-scripts build` reads; `.env.development` and `.env.test` do not
count), or any Dockerfile or YAML file in the repo sets
`GENERATE_SOURCEMAP` to `false`.

**Build output (`dist/` and `build/`).** The shared walker never enters these folders, so this rule
looks for itself, and only for source maps. It lists `dist/` and `build/` folders at the repo root
or up to two folders down (at most 200 folders listed, hidden and vendored folders and symlinks never
entered), then looks at up to 2000 files in each. A file named `*.js.map`, `*.mjs.map`, `*.cjs.map` or
`*.css.map` counts when its first 64 KiB holds the `"version"` key and a `"sources"` or `"mappings"`
key. A map counts as committed when no `.gitignore` covers it or any folder above it, so an ignored
`dist/` (the usual case) stays silent. A build folder is skipped without being read only when the
folder itself is ignored as a directory (`dist/`, `dist`, `/dist/`), because git cannot re-include a
file inside an excluded directory. A narrower rule such as `dist/*.map` (which does not reach
`dist/assets/`) or `*.map` with a `!` re-include is judged map by map, so it never silences a map it
does not cover. Maps under test or fixture paths are skipped. There is one
low finding per build folder, with the count, the first path and whether the maps embed
`sourcesContent`. The `security: allow-vite-sourcemap` pragma in a `vite.config.*`,
`webpack.config.*` or `package.json` next to the build folder, at the repo root, or in any Vite config
silences it. **A cut-short scan says so:** a build folder that hit the file cap and yielded a map
states on its own finding that more may exist. Every other capped scope, a build folder that hit the
file cap with no map in the part read or the folder listing cap, gets an info finding
(`build-output-scan-truncated`) naming it, even when another build folder did yield a map. So a
truncated scan never reads as a clean one.

## Severity rationale

**MEDIUM** for a shipped, referenced map. Sourcemaps in production do not enable remote code
execution or direct data exfiltration on their own. They are a misconfiguration that exposes
intellectual property and increases the precision of other attacks. HIGH would require a direct
exploitation path; LOW would understate the impact on a proprietary SaaS.

**LOW** where exposure needs a further step: Vite `hidden` and Angular `hidden` maps are not
advertised to the browser, webpack `nosources-*` maps carry no source text, and the Create React
App rule reports a default rather than an explicit setting.

## Known bypasses / false negatives

| Scenario | Why missed | Mitigation |
|---|---|---|
| A map in a build folder deeper than two levels, past the file cap, or named other than `*.js.map` / `*.mjs.map` / `*.cjs.map` / `*.css.map` | The build-output look is bounded on purpose. A cap hit is disclosed, never silent | Check the deployed artifact, or add a post-build step that fails on `*.map` |
| A build config under a `build/` or `dist/` directory, such as a webpack config at `build/webpack.prod.conf.js` (the classic Vue and webpack layout) | The shared walker skips directories named `build` and `dist` at any depth, so the config is never read and no rule fires | Move the config out of `build/`, or review it by hand |
| `sourcemap`, `devtool` or `productionBrowserSourceMaps` set from an environment variable or a computed value | Rules read literal values only | Human review of CI/CD env vars |
| `devtool: isProd ? 'source-map' : 'eval'` (a ternary that picks a map for production) | The `devtool` value is not a plain literal, so the rule stays silent rather than guess the branch | Review mode-conditional devtool by hand |
| `config.devtool = 'source-map'` assigned after the object literal | Only the `devtool:` key form is read | Prefer the literal key form |
| Source maps enabled by a plugin (`SourceMapDevToolPlugin`, a Rollup/Vite plugin option) | Not a literal config key | Semgrep rule for plugin options |
| A shared `webpack.common.js` / `webpack.base.js` carrying `devtool` | Not production by name, and the merge with the env-specific file is not resolved | Put `devtool` in the production file |
| Angular `sourceMap` set only through a CLI flag in CI (`ng build --source-map`) | Not in `angular.json` | Review CI build commands |
| `GENERATE_SOURCEMAP=false` set in a CI file that belongs to a different package in a monorepo | Mitigation is looked up repo-wide, so a package with maps on can be masked | Set it per package |
| CRA built through a wrapper script (`npm run build:web`) | The build command must appear in a `build*` script | Name the script `build` or `build:*` |

## False positive scenarios

| Scenario | Guard behavior | Why correct |
|---|---|---|
| `server: { sourcemap: true }` or `"hidden"` dev-server config | Silent (innermost enclosing block is `server:`) | Dev server maps never deploy |
| `// sourcemap: true`, `/* sourcemap: true */`, or a trailing comment | Silent (comment-blanked view) | Inactive configuration |
| `sourcemap: false`, `devtool: false`, `productionBrowserSourceMaps: false`, `sourceMap: false` | Silent | No maps generated |
| `devtool: 'eval-source-map'` and other `eval*` forms | Silent | Dev-only; no `.map` file is written |
| `webpack.dev.js`, `webpack.config.dev.js`, a `mode: 'development'` config | Silent | Not a production build |
| `devtool: isProd ? false : 'source-map'` | Silent (value is not a literal) | Production picks `false` |
| Angular `development` configuration with `sourceMap: true` | Silent | Never read; only `production` is judged |
| Angular `options.sourceMap: true` overridden to `false` in `production` | Silent | Production wins |
| The key text inside a string (`'set productionBrowserSourceMaps: true'`) | Silent for the new rules | A string is not a setting |
| `react-scripts` used only for `react-scripts test` while another bundler builds | Silent (no build script runs `react-scripts build`) | CRA does not produce the bundle |
| A copy under `node_modules/`, `examples/`, `tests/`, `fixtures/` | Silent for the new rules | Not shipped code |
| File contains the pragma as a comment | Silent (file-level skip, every rule) | Intentional and acknowledged |
| The pragma quoted inside a string | Does not silence | A pragma counts only as a comment |

The original Vite rule has never skipped non-product paths, and keeps that behaviour.

## Checklist items flipped

| ID | Before | After | Reason |
|---|---|---|---|
| `5-vite-sourcemaps-not-in-prod` | `manual` | `partial` | The guard detects the literal config settings; a `.map` file under `dist/` or `build/` is found by a bounded look when no `.gitignore` covers it (capped, and disclosed when cut short); maps in deeper or larger build folders and build configs under `build/` are still not seen. Status unchanged: still partial |

## Tests

Tests live in `tests/guards/test_vite_sourcemap_prod.py`. The canary plant is guard-granular (it
proves the original rule on `vite.config.js`), so each added rule is proven on its own literal path
by a planted-violation test.

| Group | Validates |
|---|---|
| Original Vite tests | True positives (build, top level, `"inline"`, quoted keys), `server:` block silence, comments, `false`, pragma, feature gate |
| Byte-identical regression | The original finding's rule id, title, severity, location, standards, message head and fingerprint are pinned |
| Block comments | `/* */`, multi-line and trailing-comment settings are silent; a real setting next to a comment still fires |
| Vite hidden | Fires; silent in `server:`, comments, strings, `false`, non-product paths; pragma silences it |
| Gates | `applies()` per stack; each rule fires only under its own feature; Vite rules stay off without `frontend` |
| Next.js | Fires for all four extensions, quoted key and assignment; silent for `false`, env/ternary values, comments, strings, `==`, look-alikes, vendor and non-product copies; pragma |
| webpack | Every source-map form with its severity; production file names fire; `false`, `eval*`, dev names, development mode, env ternaries, comments, strings, vendor copies stay silent; pragma |
| Angular | `true`, `{scripts: true}`, hidden is low, inheritance from `options` and production override, development-only, missing production, non-build targets, invalid JSON, commented JSON, distinct locations, pragma |
| Create React App | Default build fires; craco and explicit `true` fire; build script, `.env*`, Dockerfile and CI mitigations silence it; commented or `true` env does not; no build command, no dependency and non-product copies stay silent; pragma |
| Build output | `dist/` and `build/` maps fire, nested packages too; a narrow `.gitignore` (`dist/*.map`, a `!` re-include, a pattern naming another file) still fires; an ignored folder, `*.map`, `dist/**` and a nested `dist/.gitignore` stay silent; non-map files, fixture paths and symlinked folders stay silent; pragma; each cap is disclosed, including a capped map-less folder next to a folder with a map, and an uncapped scan adds no truncation finding |

# Citations

[1] agentsec checklist item `5-vite-sourcemaps-not-in-prod` (§5)
[2] OWASP:A05
[3] CWE-540, Inclusion of Sensitive Information in Source Code
