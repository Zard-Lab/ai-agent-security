---
type: Guard
title: "client-side-secret-literal"
description: "Hardcoded provider API-key / secret literal in client-side JavaScript, secrets shipped in a runtime config served to the browser, and provider keys committed inside a build bundle."
timestamp: "2026-11-04T00:00:00Z"
guard_id: "client-side-secret-literal"
checklist_section: ["6a"]
standards: ["OWASP:A02"]
---

# Hardcoded provider API-key / secret literal in client-side JavaScript

_Dean — 2026-07-22_

---

## The threat

Wiz's "From Prompts to Production" (2026), user-risk #2: vibe-coded apps hardcode a third-party secret
into client JavaScript. **Who reaches it:** any visitor. **With what privilege:** none — the value ships
in the bundle. **To what effect:** the attacker reads the live key from devtools and spends against it
(an OpenAI key = billed inference / Denial-of-Wallet) or pivots with it (an AWS `AKIA…`, a GitHub
`ghp_…`, a Slack token). Findings carry **OWASP:A02** (Cryptographic Failures — credential exposure) and
**CWE-798** (Use of Hard-coded Credentials).

## Why it's often introduced

An AI generator wires a third-party API call directly from the React client because it is the shortest
path to "it works" — the model has no notion that `import.meta.env` and inline constants are inlined into
the public bundle. The Wiz anonymized example:

```js
const h = "sk-proj-FSAFCREDACTEDOVY7EfDD-XIMrVayZub7TakA";
localStorage.setItem("openai_api_key", h);
```

On the FastAPI + React + Supabase stack the fix is a backend proxy (a Supabase Edge Function or a FastAPI
route) that holds the key server-side; the client calls that endpoint, never the third party directly.

## Detection design

1. **applies()** — any of `frontend`, `javascript` or `typescript`. The gate has to accept every
   feature the scanned suffixes can produce: `detect.py` sets `javascript` only for `.js/.jsx` and
   `typescript` for `.ts/.tsx`. Before #1082 the gate omitted `typescript`, so a TS-only repo (an
   Express/Nest/MCP backend, or an Angular frontend with no react/vite `package.json`) was never
   scanned. Whether a TS backend's committed key failed `--guards-only` (the pre-commit hook)
   depended on an unrelated `.js` file such as `eslint.config.js` existing. **Backend `.ts` is
   therefore in scope**, which makes this guard the JS/TS half of `hardcoded-llm-provider-key`
   (`.py`/`.go`), not strictly a client-side check. The HIGH finding is side-aware. A repo reached
   only through `typescript` (no `frontend`, no `javascript`) gets a "committed in JavaScript/TypeScript
   source" message, a matching title, and a remediation that says to read the key from a secret
   manager or server env var and purge it from history, instead of "ships to every visitor" and
   "proxy it through a backend" (advice a backend file cannot take). Every profile that fired before
   #1082 keeps the original title, message and remediation byte-for-byte, a `javascript`-only
   backend included, because `Finding.fingerprint()` hashes `message[:120]` and rewording it would
   orphan existing baselines and triage verdicts. The widening also brings the
   `AKIA`/`ghp_`/`glpat-`/Slack/Twilio rules to TS-only repos; those are committed credentials on
   either side.
2. **Files scanned** — `.js/.jsx/.ts/.tsx` via `iter_files`. A genuine test/fixture/example path
   (`is_nonproduct_path`) is still scanned, not skipped — a match there is **downgraded to
   `medium`** rather than dropped (added after the first review round): most keys under
   `tests/`/`fixtures/`/`examples/` really are deliberately fake, but "usually" is not "always", a
   real key pasted into a fixture during debugging is still a live leak, and a silent skip cannot
   be told apart from "no key in this file at all" — the exact same "downgrade, not suppress"
   reasoning already applied to the public-browser-key allowlist below (#488 B3), now applied
   consistently to this second suppression mechanism in the same guard, but at a different target
   severity: `medium`, not `info` — this key LOOKS real and failed the public-key allowlist,
   it's just possibly-fake by path convention, so it should stay gateable by a repo that opts into
   `--fail-on medium` (one of the three values the action's `fail-on` input, `action.yml`, accepts;
   `low` is not, so a `low` downgrade would have been un-gateable through the action at ANY
   setting — decided explicitly on PR #583's review). Comments blanked via
   `strip_js_comments` so a documented example key in a note never fires. Bundled JS under
   `dist/`/`build/` is out of the walk surface (the common case is the committed *source*).
3. **Pattern** — `_PROVIDER_KEY`: a token matching a high-confidence provider prefix with a long,
   key-shaped body, left-boundaried (`(?<![A-Za-z0-9_])`) so `myAKIA…` does not match: `sk-proj-`/
   `sk-ant-` + `{20,}`, `AKIA` + 16 upper-alnum, `ASIA`/`ABIA`/`ACCA` (temporary, bearer and
   context-specific AWS ids) + exactly 16 base32 characters, `gh[posur]_` + 36, `AIza` + 35, `glpat-` + 20,
   Slack `xox[baprs]-` anchored to its real structure (two/three `[0-9]{9,}` numeric-ID groups then a
   `[0-9A-Za-z]{20,}` secret) so a word-slug like `xoxp-not-a-real-token` does not match, `SK` + 32
   lowercase alnum (Twilio), and a Slack incoming-webhook URL (`hooks.slack.com/services/T…/B…/…`).
   Bare `sk-` is deliberately excluded (collides with BEM/skeleton class names); a bare Heroku-style
   UUID and generic `secret`/`api_key` patterns were considered (eslint-plugin-no-secrets research,
   candidate list) and deliberately NOT ported — both are far too collision-prone for this guard's precision
   bar (a UUID alone matches routine, non-secret identifiers constantly). Zero entropy analysis by
   design — the prefixes are specific enough to stay low-FP. Findings are emitted via `finditer` (not
   `search`) and name the provider, so two distinct-provider keys on one line surface as two findings.

   **(2026-11-04, trufflehog cross-check)** mirrored the same 5-provider widening made to
   this guard's Python/Go sibling `hardcoded-llm-provider-key`: Pinecone (`pcsk_` + 5-6 alnum + `_` +
   63 alnum), Replicate (`r8_` + 37 alnum/dash/underscore), Groq (`gsk_` + 52 alnum), LangSmith
   (`lsv2_pt_`/`lsv2_sk_` + 32 hex + `_` + 10 hex), and a Supabase personal access token (`sbp_` + 40
   lowercase-alnum — distinct from the service-role/anon JWT keys this stack's RLS guards already
   cover, since a PAT authenticates the Supabase management API itself).
4. **Pragma** — a `// security: allow-client-side-secret` comment anywhere in the file (a string literal
   quoting the phrase does not count, #424).
5. **Severity / rules / standards** — three rules, all `["OWASP:A02", "CWE-798"]`:
   `client-side-secret-literal/hardcoded-api-key-literal` (**high**) for a non-Google provider secret,
   `client-side-secret-literal/google-key-not-public` (**high**) for an `AIza…` the allowlist
   **refused**, and `client-side-secret-literal/public-browser-key` (**info**) for an `AIza…` the
   allowlist below identifies as a public Firebase/Maps browser key. The Google high path has its own
   rule id purely so the canary can see the allowlist widening — severity, message and remediation are
   identical to the generic high (#488 re-gate, F3). The allowlist **downgrades, it does not drop**:
   a silent skip cannot be distinguished from "no Google key here", and an allowlist is exactly the
   judgment a reader should be able to audit. `info` sits below the default `--fail-on high` gate.
   Both rules carry `path:line:col` (the column keeps two keys on one line at distinct fingerprints).

## Runtime config served to the browser (2026-12-08)

A static front end often reads deploy-time settings from a runtime config script instead of
rebuilding per environment: `public/env.js` setting `window.__ENV__`, an inline `<script>` in
`index.html`, or a template such as `env.js.template` that an entrypoint fills with `envsubst`.
Everything in that file is served to every visitor. Reported attack chains start here: the attacker
reads the runtime config before anything else, because it names the backend hosts and sometimes hands
over a credential outright. The provider-prefix rule already reads these files, but most secrets in
them have no provider prefix (a JWT signing secret, a database password, a service-role key), so two
rules were added on the same guard.

**`runtime-config-secret-key`** reads the config objects a browser loads:

- an object literal assigned to a `window`/`self`/`globalThis` global, in any JS file or inline
  `<script>`, also through `Object.freeze(`, and the one-key form `window.env.X = "..."`;
- the top-level object (`const config = {`, `export default {`) of a config script by name
  (`env.js`, `env-config.js`, `runtime-config.js`, `config.js`, `settings.js` and their
  `.template`/`.tmpl` forms) under a served folder (`public/`, `static/`, `www/`, `wwwroot/`).

A key fires when its name is secret-shaped (`secret`, `password`, `private_key`, `service_role`,
`signing_key`, `api_token`/`auth_token`/`access_token`, `access_key` but not `access_key_id`, a
`DATABASE_URL`/connection string). The
value decides the severity:

| value | result |
|---|---|
| a literal with a digit or a symbol, or 20+ letters, no whitespace, 8+ chars | **high** |
| a placeholder (`${VAR}`, `$VAR`, `{{VAR}}`, `%VAR%`, `__VAR__`, `<VAR>`), an obvious dummy (`changeme`, `xxx`, `your-...`), or `process.env.X` / `import.meta.env.X` | **medium**: the slot ships the secret once a deploy step or the bundler fills it |
| a `DATABASE_URL` without `user:pass@` | silent |
| empty, prose, shorter than 8, or a letters-only word under 20 chars (`password: "Passwort"` in an i18n table) | silent |
| a token public by design: a Mapbox public token `pk.eyJ...` (its secret twin `sk.` still fires), a Stripe/Clerk publishable `pk_live_`/`pk_test_` | silent |
| an identifier-shaped value (`access_token`, `password-field`, `app.access_token.v1`, `enabled-true-1`) under a name the secret word does NOT end (`ACCESS_TOKEN_KEY`, `REFRESH_TOKEN_STORAGE_KEY`, `passwordInputType`, `SECRET_SANTA`) | silent: a localStorage key name, an input type or a flag |

Names that carry a secret-shaped word but are public or describe the secret stay silent:
`publishable`, `anon`, `public`, `site_key`, `client_id`, and names ending in `url`, `path`,
`length`, `min`/`max`, `label`, `placeholder`, `message` and similar (`passwordResetUrl`,
`passwordMinLength`).

**The identifier-shaped exemption is name-gated on purpose (#1261 review, M1).** An identifier
value is two or more words joined by `_`, `-`, `.` or `:`, the first letters-only and the rest
letters-only or a tail of at most two characters (`v1`, `2`). It is silent only when the secret word
is not the END of the name (a trailing `key` is allowed after `secret`/`password`/`service_role`, so
`JWT_SECRET_KEY` and `SERVICE_ROLE_KEY` count as ending in it). So `DB_PASSWORD: "my-db-pass-01"`
and `JWT_SECRET: "canary-signing-secret-0123"` still fire HIGH, and so does a random value under a
storage-key name (`ACCESS_TOKEN_KEY: "9f86d081884c7d65f2a0"`). The cost is a weak, word-shaped secret
under a qualified name (`JWT_SECRET_PROD: "my-super-secret"`), which is now silent; see Known
bypasses.

**`runtime-config-env-dump`** (medium) reads Dockerfiles and entrypoint scripts (`*.sh`,
`docker-entrypoint*`, `entrypoint*`) for a step that writes the **whole** environment into a served
file: `printenv`/`env`/`export -p` piped or redirected, `jq -n env`, or `JSON.stringify(process.env)`,
landing in a `.js` file, or a `.json` file on a served path (`html`, `public`, `static`, `www`, `dist`,
`build`, `assets`). Every secret the web container holds then becomes public. Each `&&`/`;` command is
read on its own, outside quotes, `$( )` and a `( )` subshell, so `echo "x = $(jq -n env);" > env.js`
and `(printenv; echo) > env.js` are each one command; a subshell whose dump has its own redirect
(`(printenv > /tmp/debug.txt; echo) > env.js`) does not pair with the outer target. A
`writeFileSync("/app/public/env.js", JSON.stringify(process.env))` pairs its target with the dump
even though the path comes first, but only inside that one call (no `)` or `;` between them).

An allowlist filter **between the dump and the file** (`printenv | grep '^VITE_'`, `sed -n`,
`awk '/^PREFIX/'`, `awk -F= '/^PREFIX/'`, `awk -F= '$1 ~ /^PREFIX/'`) is the documented safe shape and
stays silent, and so does a names-only `cut -d= -f1` (no values). `grep -v` is a denylist and still
fires; `cut -d= -f2` keeps the values and still fires; and a filter AFTER the file
(`env | tee /usr/share/nginx/html/env.js | grep VITE`) does not help, because `tee` has already written
everything, so it fires too (#1261 review, M3).

**Unfiltered `envsubst` is deliberately not flagged.** `envsubst < env.js.template > env.js` only
fills the variables the template names, so it is not a dump. What leaks is a secret-named slot in the
template, and `runtime-config-secret-key` reads the template.

Both new rules skip test, fixture and example paths outright (a placeholder config there is expected),
and honour the same file-scoped pragma: `// security: allow-client-side-secret` in JS,
`# security: allow-client-side-secret` in a shell script or Dockerfile, or the raw text in an HTML
comment.

**Cost is linear in the file (#1261 review, M2).** An object's span is read once: an open nested in
a span already read, or any open after an unbalanced one (whose span runs to the end of the text), is
skipped, because its pairs were read with the enclosing span. Before that, 2000 repeated unbalanced
`window.x = {` lines took 7.9s. Inline `<script>` bodies are found by a find loop that stops at the
first unclosed tag, not by a lazy regex that retried from every unclosed `<script>` (8000 took 12s),
and a hit's line is a bisect into line starts built once per file, not a per-hit `count`.

**Real-world check (2026-12-08).** Run over 31 public files found by code search (runtime config
scripts, inline `window.__ENV__` pages, and 16 frontend entrypoint scripts): 5 findings, all real. A
media-server secret and a hardcoded admin password as literals (high), and three `{{PASSWORD}}`-style
slots a server fills into the page (medium). The search also surfaced an `AccessKey` the first name
list missed, now added. No entrypoint fired: 14 of the 16 filter to a public prefix or read one named
variable at a time, and the other two dump in two steps (`printenv > .env`, then a loop that copies
`.env` into `env-config.js`), which is the known gap below. One of those two filters inside the loop
and is safe, which is why a two-step heuristic was not added.

## Committed build bundles (2026-12-09)

The shared walker never enters `dist/` or `build/`, so the source rules cannot see a key that only
survives in the generated bundle: the source was cleaned and the old build was not, or the key came
from a build-time variable. `client-side-secret-literal/provider-key-in-committed-bundle` (high) reads
the `.js`, `.mjs` and `.cjs` files of a build folder that no `.gitignore` covers, with the same bounded
folder look the committed-source-map rule in `vite_sourcemap_prod` uses (folders at the root or up to two
levels down, 2000 files per folder).

- **Bounds.** The first 2 MiB of each file is read (a minified bundle is often one long line), at most
  ten findings per build folder, one per provider per file. The finding's location is the line and
  column of the key in the bundle.
- **Skipped on purpose.** Google `AIza` keys (a Firebase web key or Maps browser key is public by design,
  and the source rule's context check cannot run on minified code), and any match containing `EXAMPLE`
  (the documented AWS sample key, which many SDK bundles carry).
- **A gitignored folder or file is not read**, even when it was committed before the ignore rule
  was added: an ignore entry does not untrack a file. Run gitleaks on the history for that case.
- **Pragma and paths.** `// security: allow-client-side-secret` inside a bundle silences that file. A
  bundle under a test, fixture or example path is downgraded to medium, not dropped.
- **Never a clean-looking cut.** `committed-bundle-scan-truncated` (info) is added when the folder
  listing, the per-folder file cap, the 2 MiB read, the finding cap, an unreadable file or a folder
  that could not be listed stopped the look, and it names the folder and the reason.

**Real-world check (2026-12-09).** Run over 7 public repos that commit build output (628, 32, 11, 9, 9, 8
and 2 bundle files, three.js and a 600-file date library among them): one finding, a real-shaped AWS
access key id (`AKIA…`, not the documented sample) assigned to a variable in a committed S3 helper; the
other six were silent. The first version took 35s on the 600-file folder because it stripped comments
for the pragma check on every file; the pragma and `.gitignore` questions are now asked only for a
file that has a candidate key (2.4s), which leaves a pragma in force for every file that could report.

## When NOT to flag

A short `sk-` fragment or a hyphenated class (`"sk-loading-spinner-container"`) has no key-shaped body —
silent. An identifier ending in a prefix (`myAKIAHelper`) fails the left boundary — silent. A Slack-prefixed
word-slug (`"xoxp-not-a-real-token-just-a-css-slug"`) lacks the numeric-ID structure — silent. A `.env`
`VITE_*` secret name belongs to `vite-client-secret`; PEM key material belongs to
`hardcoded-private-key-in-source` — neither double-fires here. Use the pragma for a confirmed fake/fixture
value the linters don't already exclude — a test/fixture path alone is no longer sufficient to silence a
finding: it fires at `medium` instead of `high`, not silently.

**Documented placeholder keys are not excluded.** This guard has no token-level placeholder check
(unlike `hardcoded-llm-provider-key`), so AWS's documentation key `AKIAIOSFODNN7EXAMPLE` fires HIGH
in a product path, the same as a real key. That has been true under `javascript` all along, and
#1082 extends it to TS-only repos, `.d.ts` declarations included. It is recorded as accepted rather
than narrowed in the #1082 fix: the existing tests use that very literal as a positive. Use the pragma
for a file that legitimately carries it.

**Public browser keys are downgraded to `info`, not reported HIGH.** A Firebase web `apiKey` and a
Google Maps JS browser key have exactly the `AIza` + 35 shape, and Google documents both as non-secret
and REQUIRED in client code — the key identifies the project, and access is controlled by API-key
restrictions and Firebase Security Rules, not by secrecy. Reporting them HIGH with "rotate the exposed
key immediately" gave every React+Firebase app an unfixable finding in a CI gate (#488 review), the
same class the round-2 backlog's public-OAuth-client-ID allowlist addresses.

### The allowlist invariant

> An `AIza…` token may be downgraded only when something actually **identifies** it as Google's
> documented public browser key — a **host+path**, a **name that asserts which side it lives on**, or
> the token's **own enclosing structure**. Never a topical word, an import, or a neighbouring
> statement in a line window.

The corollary is the part this guard kept getting wrong: *an allowlist that reads the neighbourhood
spares the neighbourhood, not the identifier*. Both fail-open regressions on this branch were a
±6-line window standing in for evidence about the key itself (#488 review B3, then #488 independent
gate H1/H2).

Four accepted shapes, of deliberately different strictness because they carry different evidence:

| shape | example | what corroborates it |
|---|---|---|
| the Maps **JavaScript API** script URL | `https://maps.googleapis.com/maps/api/js?…&key=AIza…` | nothing further — the authority host **and** the `/maps/api/js` path identify a browser-only endpoint. The host+`key=` must sit in one unbroken URL token (no quote/backtick/space between) and the host must be the URL's authority (`//maps.googleapis.com/…`) |
| a **browser-explicit** binding name | `googleMapsApiKey`, `NEXT_PUBLIC_FIREBASE_API_KEY`, `VITE_FIREBASE_API_KEY` | a weak topical context word (`firebase`, `places`, `geocod`, …) in ±6 lines. The bundler-public prefixes are compiled into the bundle *by definition*, and `googleMapsApiKey` is `useJsApiLoader`'s own prop — the name asserts the side |
| the **ambiguous** `GOOGLE_MAPS_API_KEY` | `const GOOGLE_MAPS_API_KEY = "AIza…"` | a **structural** marker (`@react-google-maps`, `maps.googleapis`, `useJsApiLoader`, `new Loader(`, `initializeApp`, `firebase/`, `getFirestore`, `@googlemaps/`) in ±6 lines. Without a public prefix this name is equally the convention for a **server-side** Geocoding / Places-Web-Service key |
| the **generic** `apiKey` / `api_key` | `{ apiKey: "AIza…", authDomain: … }` | a Firebase sibling field (`authDomain`, `projectId`, `appId`, …) or a structural marker **in the token's own enclosing expression** — the innermost two bracket levels plus the callee in front of them, so `initializeApp({ apiKey })` and `new Loader({ apiKey })` qualify and a top-level `const apiKey = …` has only its own line to vouch for it |

A bare `AIza…` with no such identification — a server-side Google API key pasted into client JS — still
fires HIGH. `getAuth(` is deliberately **not** structural evidence: it is Clerk's and NextAuth's
spelling at least as often as Firebase's.

**Residuals, both directions (measured, accepted):**

- *fail-closed:* a Firebase config object carrying **only** `apiKey` and no sibling field
  (`const firebaseConfig = { apiKey: "AIza…" }`) fires HIGH — nothing in the expression identifies it,
  and Google's own snippet always ships 5-6 fields. Widening to the assignment-target name would
  reintroduce a name-shaped blanket, so it is left fail-closed; use the pragma.
- *fail-open:* a non-Firebase object that happens to pair `projectId` with `apiKey` (a GCP-ish config)
  is downgraded — `projectId` is Firebase's own field name, so the two are not separable by shape.
- *fail-open:* a genuinely secret Google key placed **inside** a real Firebase config object, under the
  `apiKey` field, is indistinguishable from the public one and is downgraded.
- *bounded scan:* the bracket walk is capped at `_MAX_SCOPE_CHARS` (4000) in each direction. This is
  **not** O(1) per match — `_enclosing_expression` joins the file on every call, so per-match cost still
  rises with file size (measured; the earlier claim here was wrong — #488 re-gate, F5). What the cap buys
  is the pathological shape. The structure view is built ONCE PER FILE, not per match — building it
  per match made the scan super-linear (2000 matches took 16s; re-gate M1). Measured after the fix:
  400 `apiKey` fields 0.118s, 2000 fields 0.545s.
  Hitting the cap yields a **narrower** scope, so it fails closed — `_statement_slice` is what makes that
  true, since the previous whole-line fallback could be *wider* than the bracket scope (F2).
  `_enclosing_expression` is total: a negative or past-the-end index/column is clamped and an unbalanced
  bracket just narrows the slice (`test_enclosing_expression_is_total`,
  `test_enclosing_expression_clamps_negative_index`).
- *fail-closed:* more than `_SCOPE_LEVELS` (2) of nesting never reaches the callee, so
  `initializeApp({ a: { b: { apiKey: "AIza…" } } })` stays HIGH (#488 re-gate, F9). Correct direction,
  recorded so it is not rediscovered as a bug.
- *scope is the STATEMENT, not the line:* at top level the corroboration scope is the token's own
  statement. A neighbouring statement sharing the line (`const cfg = {...}; const apiKey = "AIza…"`)
  must not vouch for it — that was H2's failure mode at line granularity (#488 re-gate, F4,
  `test_same_line_neighbouring_statement_does_not_corroborate`).
- *the guard does not lex JavaScript:* structure for both scope walks comes from
  `guards/base.py::strip_js_comments(src, strip_strings=True)` — offset-preserving, and it already
  models regex literals and template literals. The walks read that blanked view; the slice is taken
  from the REAL source. Three consecutive rounds of hand-rolled scanning each reopened the same
  fail-open on the next unmodelled construct — a brace inside a string (fixup gate C1), a quote
  inside a `/…/` regex, then an unterminated backtick masking to EOF (re-gate C1/C2) — so the guard
  stopped owning lexical analysis rather than adding a fourth rule.
- *structure from the blanked view, CONTENT from the real source:* this split is load-bearing in both
  directions. Reading structure from the real source lets a brace in a string move the depth;
  reading content from the blanked view would delete quoted object keys, and `{ "authDomain": … }`
  is ordinary JavaScript — every legitimate Firebase config would stop corroborating its own key and
  fire HIGH, the unfixable-CI-finding class this guard exists to avoid. Pinned by
  `test_lexical_constructs_cannot_widen_the_scope` and `test_quoted_object_keys_still_corroborate`.
- *a prefix asserts the SIDE, not the sensitivity:* `VITE_SECRET_API_KEY` holding a real server key is
  spared. The developer has both leaked it into the bundle and told this guard it is public, and the
  name cannot separate those two. Inherent to the prefix rule above; pinned by
  `test_bundler_public_prefix_residual_a_prefixed_secret_is_spared` so a change to it is deliberate
  (#488 fixup gate, M1).
- *bundler-public names are a PREFIX RULE:* any `(NEXT_PUBLIC|REACT_APP|VITE|PUBLIC|GATSBY|EXPO_PUBLIC)_*API_KEY`
  asserts the client side. It was an enumeration of exact names, which made the verdict depend on which
  bundler the app used — `VITE_GOOGLE_MAPS_API_KEY` fired HIGH while `NEXT_PUBLIC_GOOGLE_MAPS_API_KEY`
  did not (#488 re-gate, F1, `test_bundler_public_prefix_is_a_rule_not_an_enumeration`).

**Provider labels are per-provider.** `sk-proj-` maps to OpenAI and `sk-ant-` to Anthropic, not to one
combined label. Two distinct leaked keys on the same line share the `file:lineno` location, so a shared
label made their messages byte-identical and collapsed them to one fingerprint — waiving one waived the
other (#488 review).

**Known false-positive class (accepted, zero-entropy trade-off):** the Google alternative `AIza` + 35
shares the base64url alphabet (`[0-9A-Za-z_-]`), so a base64url blob — most commonly a JWT segment
embedded in client JS — that happens to contain the literal `AIza` followed by 35 more base64url chars
collides. It is narrow (needs the 4-char `AIza` to land, ~1/62⁴ per position) and is the industry-standard
Google-key shape (matches `gitleaks`' default rule), so it is left as-is rather than tightened; a standard
(`+/`-alphabet) base64 data URI does not collide. The `// security: allow-client-side-secret` comment is the
escape hatch if it ever fires on a real JWT.

## Tests

| Test | What it checks |
|---|---|
| `test_client_side_secret_literal_fires_openai_project_key` | `sk-proj-…` literal → high finding |
| `test_client_side_secret_literal_fires_aws_and_github` | `AKIA…` + `ghp_…` both fire |
| `test_client_side_secret_literal_fires_on_a_temporary_aws_key` / `..._silent_on_an_asia_word` | `ASIA`/`ABIA`/`ACCA` ids fire; `ASIAPACIFIC…` words, a lowercase or longer run stay silent |
| `test_client_side_secret_literal_fires_google_key` | `AIza…` fires |
| `test_firebase_web_config_key_does_not_fire_high` | FP-bait (#488): a Firebase web `apiKey` in its config object is a public project id |
| `test_google_maps_browser_key_does_not_fire_high` | FP-bait (#488): a Maps JS browser key in a `Loader({...})` |
| `test_bare_google_api_key_still_fires` | the other direction: an `AIza…` with no Firebase/Maps wiring is still a leak |
| `test_openai_and_anthropic_keys_are_distinct_findings` | FN-guard (#488): two keys on one line keep two fingerprints |
| `test_unrelated_server_key_near_a_firebase_config_still_fires` | FN-guard (B3): proximity alone must not exempt |
| `test_firebase_config_alone_is_info_not_high` / `test_maps_browser_key_is_info` | the downgrade contract: disclosed, never HIGH |
| `test_generic_apikey_name_near_a_topical_word_still_fires_high` | FN-guard: a topical word in **code** (never a comment — `run()` strips comments before the window is built, so a comment fixture pins nothing) does not corroborate `apiKey` |
| `test_maps_script_url_key_is_info_not_high` | the `?key=` script-URL shape is a browser key |
| `test_non_google_url_with_a_key_param_still_fires_high` | FN-guard (H1): `?key=` on a non-Google host is not the Maps URL |
| `test_geocoding_web_service_key_still_fires_high` | FN-guard (H1): Google's own **server-side** Geocoding Web Service URL |
| `test_maps_js_path_as_a_query_value_still_fires_high` | FN-guard (H1): the path as a query *value* of another host |
| `test_server_key_below_a_firebase_config_is_not_blanketed` | FN-guard (H2): a neighbouring config object does not vouch |
| `test_server_key_below_a_lone_firebase_import_still_fires_high` | FN-guard (H2): a file-level import does not vouch |
| `test_clerk_getauth_does_not_corroborate_a_google_key` | FN-guard (H2): `getAuth(` is Clerk's spelling too |
| `test_screaming_snake_maps_key_on_a_topical_word_alone_fires_high` | FN-guard (H7): `GOOGLE_MAPS_API_KEY` names the product, not the side |
| `test_two_public_browser_keys_on_one_line_are_distinct_findings` | FN-guard (H5): the `info` path carries a column too |
| `test_maps_script_url_shapes_stay_info` / `test_real_firebase_and_maps_wiring_stays_info` / `test_screaming_snake_maps_key_with_real_maps_wiring_stays_info` | the traded-against direction: the narrowing must not re-create the unfixable CI finding |
| `test_client_side_secret_literal_fires_pinecone_key` / `_fires_replicate_key` / `_fires_groq_key` / `_fires_langsmith_key` / `_fires_supabase_pat` | each of the 5 trufflehog-cross-check providers fires, labeled correctly |
| `test_client_side_secret_literal_silent_short_new_provider_prefixes` | FP-bait: each of the 5 new provider prefixes, too short to be real, stays silent |
| `test_client_side_secret_literal_fires_real_slack_token` | a structured `xoxb-<ids>-<secret>` token fires |
| `test_client_side_secret_literal_silent_slack_word_slug` | `xoxp-not-a-real-token-…` word-slug stays silent |
| `test_client_side_secret_literal_multi_provider_one_line` | two distinct-provider keys on one line → two findings |
| `test_client_side_secret_literal_silent_short_prefix` | `sk-loading-…` class + bare `sk-` stay silent |
| `test_client_side_secret_literal_silent_identifier_ending_in_prefix` | `myAKIAHelper` identifier stays silent |
| `test_client_side_secret_literal_silent_in_comment` | a commented example key does not fire |
| `test_client_side_secret_literal_pragma_silences` | the opt-out pragma silences the file |
| `test_client_side_secret_literal_downgrades_nonproduct_not_drops` | a `tests/*.spec.ts` fixture key downgrades to `medium`, is not dropped |
| `test_client_side_secret_literal_nonproduct_pragma_still_fully_suppresses` | the pragma still fully silences a finding even under a test path |
| `test_client_side_secret_literal_applies_gate` | frontend/javascript/typescript on, python/go off |
| `test_issue_1082_ts_backend_key_fires_high` / `test_issue_1082_ts_mcp_positional_anthropic_key_fires_high` | #1082: a TS-only backend's key fires HIGH, including on a non-credential variable name |
| `test_issue_1082_ts_only_firebase_config_stays_info` / `test_issue_1082_ts_only_comment_and_env_read_stay_silent` / `test_issue_1082_ts_only_pragma_silences_but_a_quoted_pragma_does_not` / `test_issue_1082_ts_only_nonproduct_path_is_downgraded_not_dropped` | the traded-against direction of the #1082 widening: the allowlist, comment-stripping, pragma and non-product downgrade all hold on a TS-only repo |
| `test_issue_1082_message_is_side_aware_without_moving_existing_fingerprints` | TS-only gets the side-neutral message; every pre-#1082 profile keeps the original text |
| `test_issue_1082_title_and_remediation_are_side_aware` | TS-only gets a side-neutral title and remediation; every pre-#1082 profile keeps both verbatim |
| `test_issue_1082_ts_only_documented_aws_placeholder_is_an_accepted_high` | the AWS documentation key in a TS-only `.d.ts` fires HIGH (accepted, see "When NOT to flag"), and the pragma silences it |
| `test_issue_1082_checklist_applies_when_matches_the_guard` | the checklist item's `applies_when` agrees with `applies()` |
| `test_issue_1082_real_pipeline_ts_backend_gates_regardless_of_a_stray_js_file` | real detect → select → run: an Express+TS repo gates HIGH at the same locations with or without an `eslint.config.js`; the stray `.js` adds `javascript` and so switches the wording back to the client text, which the test pins |
| `test_runtime_config_window_global_secret_literal_fires_high` | a secret-named literal in `window.__ENV__` fires high at its own line and column |
| `test_runtime_config_bracket_global_and_any_js_path_fire` | `window['_env_'] = {...}` fires outside a served folder too |
| `test_runtime_config_served_named_script_top_level_object_fires` | `public/config.js` with a plain `const config = {...}` fires |
| `test_runtime_config_plain_object_outside_served_config_is_silent` | FP-bait: the same object in ordinary source, or a `config.js` outside a served folder |
| `test_runtime_config_placeholder_and_bundler_env_fire_medium` | `${VAR}` in `env.js.template` and `process.env.X` fire medium |
| `test_runtime_config_public_and_about_secret_names_are_silent` | FP-bait: anon/publishable names, reset URL, min length, prose, label, URLs without credentials, empty value |
| `test_runtime_config_db_url_with_credentials_fires` | a `DATABASE_URL` with `user:pass@` fires |
| `test_runtime_config_inline_script_in_html_fires_with_real_line` | an inline `<script>` in `index.html` fires at the file's real line |
| `test_runtime_config_key_inside_a_string_value_is_silent` / `test_runtime_config_commented_out_pair_is_silent` | a key-shaped run inside a string, or a commented-out pair, does not fire |
| `test_runtime_config_pragma_and_test_path_silence` / `test_runtime_config_pragma_inside_a_string_does_not_silence` | the pragma silences only as a comment; a fixture path is skipped |
| `test_runtime_config_freeze_and_member_assignment_fire` | `Object.freeze({...})` and `window.env.X = "..."` fire; a `==` comparison does not |
| `test_runtime_config_translation_words_are_silent` | FP-bait: an i18n table with `password: "Passwort"` |
| `test_env_dump_printenv_into_served_js_fires` | `printenv \| sed ... > /usr/share/nginx/html/env.js` fires medium |
| `test_env_dump_jq_inside_quotes_and_dockerfile_exec_form_fire` | `$(jq -n env)` inside quotes, and an exec-form `CMD` writing `config.json` |
| `test_env_dump_denylist_filter_still_fires` | `grep -v` is a denylist and still fires |
| `test_env_dump_safe_shapes_are_silent` | FP-bait: allowlist `grep`, `envsubst`, a dump to `/tmp`, a commented dump, `env VAR=x cmd` |
| `test_runtime_config_access_key_fires_but_access_key_id_is_silent` | an `AccessKey` fires; `AWS_ACCESS_KEY_ID` (an id, not a secret) does not |
| `test_env_dump_pragma_silences` / `test_env_dump_continuation_line_is_joined` | the `#` pragma; a backslash-continued `RUN` reports its first line |
| `test_runtime_config_storage_key_names_and_public_tokens_are_silent` | FP-bait (#1261 M1): `ACCESS_TOKEN_KEY: "access_token"`, an input type, a `SECRET_SANTA` flag, Mapbox `pk.eyJ...`, a `pk_live_` key |
| `test_runtime_config_real_secrets_in_the_storage_key_shape_still_fire` | the traded direction: real values under the same names, `DB_PASSWORD: "my-db-pass-01"`, a random value under `ACCESS_TOKEN_KEY`, Mapbox `sk.` all fire high |
| `test_runtime_config_unterminated_input_is_linear` | #1261 M2: repeated unbalanced `window.x = {` and unclosed `<script>` scale linearly (`assert_growth`) |
| `test_runtime_config_nested_and_unbalanced_objects_still_report_every_secret` / `test_runtime_config_many_hits_report_correct_lines` | the skip of already-read spans drops no pair; the line-start bisect reports the same line and column |
| `test_env_dump_review_shapes_now_fire` / `test_env_dump_review_safe_shapes_stay_silent` | #1261 M3, both directions: `export -p`, `writeFileSync` before the dump, a subshell, `tee` before a grep fire; `awk -F=` allowlists, names-only `cut`, an unrelated `console.log` of the env stay silent |
| `test_provider_literal_and_secret_named_key_report_each_rule_once` | #1261 L3: a provider literal and a secret-named key on one line report under their own rule ids and columns, also when the literal is the key's value |
| `test_bundle_key_in_committed_dist_fires_high_with_line_and_column` | a key in `dist/` fires high at the bundle's own line and column |
| `test_bundle_in_build_folder_one_level_down_and_mjs_cjs_fire` | `web/build/...` and `.mjs`/`.cjs` files are read |
| `test_bundle_gitignored_folder_or_file_is_silent` / `test_bundle_gitignored_file_next_to_a_committed_one_only_reports_the_committed` | an ignored folder or file is not read; its committed neighbour still fires |
| `test_bundle_google_key_and_documented_aws_example_stay_silent` | FP-bait: a Firebase web key and the AWS sample key in a bundle stay silent |
| `test_bundle_pragma_in_the_bundle_silences_it` / `test_bundle_fixture_path_is_downgraded_not_dropped` | the pragma silences; a fixture path is medium, not dropped |
| `test_bundle_only_the_bundle_look_reads_dist` | the source rule still never walks `dist/`, so the key is reported once |
| `test_bundle_one_finding_per_provider_per_file_and_distinct_fingerprints` | one per provider per file, with distinct fingerprints |
| `test_bundle_per_folder_cap_is_disclosed_not_silent` | past ten findings the info truncation note appears |
| `test_bundle_finding_cap_stops_the_per_file_comment_strip` | once the cap is full no later file pays the pragma check |
| `test_bundle_unreadable_file_keeps_every_other_finding` | one unreadable bundle is disclosed and costs no other finding |
| `test_bundle_unlistable_subfolder_is_disclosed` / `test_bundle_unlistable_build_folder_is_disclosed` | a build folder or sub-folder that cannot be listed is named in the note, and the readable rest still reports |
| `test_bundle_oversized_file_is_disclosed` / `test_bundle_file_count_cap_is_disclosed` | the 2 MiB read and the per-folder file cap each appear in the note |
| `test_bundle_pragma_in_a_string_or_a_sibling_file_does_not_silence` | a quoted pragma, or one in another bundle, silences nothing |
| `test_bundle_gitignore_negation_still_fires` | `dist/*` with `!dist/a.js` leaves the re-included bundle in scope |
| `test_bundle_clean_build_folder_reports_nothing` / `test_bundle_deeper_than_two_levels_is_not_read` | a clean folder is silent; a build folder three levels down is a pinned known gap |

## Canary — both directions are planted

The guard plants **six** violations and `expects` lists **all six** rules. The first three:

| plant | rule | severity |
|---|---|---|
| `components/api_client.js` — an OpenAI `sk-proj-` literal | `hardcoded-api-key-literal` | HIGH |
| `components/firebase_config.js` — a Firebase web `apiKey` with `authDomain`/`projectId` siblings in the same object literal | `public-browser-key` | `info` |
| `components/gcp_server_key.js` — an `AIza…` server key beside a real Firebase config | `google-key-not-public` | HIGH |

The runtime-config rules add two more: `public/runtime-config.js` (a `window.__RUNTIME_CONFIG__`
with a prefix-free `JWT_SECRET` literal, so only `runtime-config-secret-key` can see it) and
`frontend-docker-entrypoint.sh` (`printenv | sed ... > /usr/share/nginx/html/env.js`, for
`runtime-config-env-dump`). The sixth is `dist/assets/index-canary.js` (an `sk-ant-` literal in a
committed bundle), which only the bounded bundle look can see.

Both regressions this guard has shipped were a **silent flip between downgrading and not**, which a
one-rule canary cannot see. Two rules were not enough either, and the reason is worth recording because
it is not obvious: `canary.compare()` asks whether each expected rule fires **anywhere**, so the
non-Google `sk-proj-` plant kept `hardcoded-api-key-literal` alive no matter how far the `AIza`
allowlist widened. A third plant alone did not fix that — **measured, 2026-08-04: adding
`gcp_server_key.js` while every high finding still shared one rule id left the widening undetected.**
What closes it is the *distinct rule id*: only `AIza` tokens can produce `google-key-not-public`, so
widening the allowlist stops it firing and `doctor --canary` reports DEAD.

Verified by mutation. **Every row patches the NAMED constant it claims to change** — the first
version of this table patched the whole `_is_public_browser_key` function while labelling the row a
regex change, and so recorded a result the stated mutation does not produce (#488 fixup gate, C2):

| mutation | canary |
|---|---|
| scope unit reverts to a ±6-line window (H2's class) | **DEAD** |
| the walks stop skipping string content (C1's class) | **DEAD** |
| `_FIREBASE_SIBLING` widened to match anything | **DEAD** |
| allowlist spares every `AIza` (max widening) | **DEAD** — `google-key-not-public` gone |
| allowlist spares nothing (max narrowing) | **DEAD** — `public-browser-key` gone |
| `_MAPS_URL_KEY` widened to any `?key=` URL (H1's own class) | **ALIVE — accepted gap** |

**The accepted gap is real and recorded rather than papered over.** A token inside a `?key=` URL never
reaches the allowlist's generic path, so the single high plant cannot see `_MAPS_URL_KEY` widening.
Covering it would need a second rule id for the URL path; judged not worth the reporting-model churn.
`test_canary_gap_maps_url_widening_is_not_covered` pins the gap and fails if someone closes it without
updating this section.

The siblings in `firebase_config.js` are load-bearing (they are the corroboration; a nearby line would
not be), and in `gcp_server_key.js` the server key must stay **outside** the config object — that is
exactly the H2/F4 shape.

## Known bypasses

A non-listed / internal token shape is not matched (use `gitleaks` for entropy coverage). Splitting the
literal (`"sk-proj-" + rest`) or base64/hex-encoding it evades a prefix match. A key read from a fetched
config at runtime is not a source literal. A bundle under `dist/` or `build/` is read only by the committed-bundle rule, which skips `AIza` keys and a build folder deeper than two levels.

For the runtime-config rules: a config object built in steps other than the one-key member form
(`Object.assign(window, {...})`, a spread, a computed key), a value split across lines or
concatenated, a secret-named key spelled outside the name list (`JWT_SIGN`, and a bare
`GITHUB_TOKEN`/`SESSION_TOKEN`: only the api/auth/access/refresh/bearer token names are listed,
because a per-session `csrfToken` in a server-rendered window global is by design), a letters-only
secret under 20 characters, and an identifier-shaped weak secret under a name the secret word does not
end (`JWT_SECRET_PROD: "my-super-secret"`) are not seen. For the dump rule: an environment loop spread
over several lines (`env | while read ...` with the redirect on a later line, or `printenv > .env`
followed by a loop that copies `.env` into the served file), `cat .env > public/env.js`, a dump
written by a build script in another language (or a `.js` script file run by `node`, which this rule
does not read), a `writeFileSync` whose path is not a string literal (`path.join(dir, "env.js")`),
a dump whose own stderr redirect comes first (`printenv 2>/dev/null > env.js`), and a stdout dump
through `set` or `declare -px` are not seen.

## What this guard does NOT prove

Silence does not mean the client holds no secrets — only that no *listed-provider* literal appears in
scanned source. It performs no entropy analysis (a random-looking custom token is invisible), does not
resolve concatenated/encoded values, and says nothing about a secret injected at build time. For a
runtime config it reads the shapes listed above, not every way a page can load settings. Pair with `gitleaks` (entropy + git history) and `vite-client-secret` (`.env`) for
fuller coverage.

# Citations

[1] agentsec checklist item `6a-no-provider-key-literal-in-client-js` (§6a)
[2] OWASP:A02
[3] Create React App, "Adding Custom Environment Variables": anything in the client build is public — https://create-react-app.dev/docs/adding-custom-environment-variables/
[4] GNU gettext, `envsubst` invocation: substitutes only the variables named in SHELL-FORMAT when it is given — https://www.gnu.org/software/gettext/manual/html_node/envsubst-Invocation.html
