"""Guard: a provider API-key / secret literal hardcoded in client-side JavaScript (§6a — HTTP Security).

Wiz's "From Prompts to Production" (2026) user-risk #2: vibe-coded apps routinely paste a third-party
secret straight into client JavaScript, where it ships to every visitor in the bundle:

    const h = "sk-proj-FSAFCREDACTEDOVY7EfDD-XIMrVayZub7TakA";   // OpenAI key, now public
    localStorage.setItem("openai_api_key", h);

Anyone who opens the browser devtools reads the key and can spend against it (or pivot with an AWS /
GitHub / Slack token). A client-side app can never hold a secret: the correct pattern is to proxy the
call through a backend (a Supabase Edge Function, a FastAPI route) that holds the key server-side.

This guard is a dependency-free complement to the optional `gitleaks` runner: it matches only a small
set of **high-confidence provider prefixes** (so it stays low-FP with zero entropy analysis), scoped to
`.js/.jsx/.ts/.tsx` on a frontend/JS/TS stack, so a TS-only backend is in scope too (#1082; it is the
JS/TS half of `hardcoded-llm-provider-key`). `vite-client-secret` covers `.env` files and
`hardcoded-private-key-in-source` covers PEM key material; neither matches a bare `sk-proj-…` literal.

  **`hardcoded-api-key-literal`** (HIGH): a `.js/.jsx/.ts/.tsx` token matching a NON-Google provider
  secret prefix with a sufficiently long body — OpenAI (`sk-proj-…`), Anthropic (`sk-ant-…`), AWS
  access-key id (`AKIA…`, and temporary `ASIA…`), GitHub (`ghp_`/`gho_`/`ghs_`/`ghu_`/`ghr_`), Slack API token
  (`xox[baprs]-…`), GitLab (`glpat-…`), Twilio (`SK` + 32 lowercase alnum), a Slack
  incoming-webhook URL (`hooks.slack.com/services/T…/B…/…`), or — mirroring the same five
  providers `hardcoded-llm-provider-key` widened to (trufflehog cross-check,
  2026-11-04) — Pinecone (`pcsk_…`), Replicate (`r8_…`), Groq (`gsk_…`), LangSmith (`lsv2_pt_…`/
  `lsv2_sk_…`), or a Supabase personal access token (`sbp_…`).

  **`google-key-not-public`** (HIGH): a Google `AIza…` token that the allowlist below REFUSED. Same
  severity, message and remediation as the rule above — it carries its own id solely so the liveness
  canary can see the allowlist widening, which is invisible while every HIGH shares one rule id
  (#488 re-gate F3). Splitting on provider is not a reporting decision; do not read meaning into it.

  **`public-browser-key`** (INFO): an `AIza…` token that the allowlist below identifies as a PUBLIC
  Firebase-web / Google-Maps-JS browser key. Google documents these as non-secret and REQUIRED in
  client code, so firing HIGH ("rotate immediately") is an unfixable CI finding — but the key is
  disclosed at `info`, not dropped, so the allowlist judgment stays auditable.

  **`runtime-config-secret-key`** (HIGH, or MEDIUM for a placeholder): a secret-NAMED key
  (`*SECRET*`, `*PASSWORD*`, `*PRIVATE_KEY*`, `*SERVICE_ROLE*`, `API_TOKEN`/`AUTH_TOKEN`/
  `ACCESS_TOKEN`/`REFRESH_TOKEN`/`BEARER_TOKEN` (not every `*_TOKEN`), a `DATABASE_URL` that
  carries credentials, ...) in a config object the browser loads: an object literal assigned to a
  `window`/`self`/`globalThis` global (also through `Object.freeze(`, or one key at a time as
  `window.env.X = "..."`) in any JS file or inline `<script>`, or the top-level object of a named
  config script under a served folder (`public/env.js`, `static/runtime-config.js`), templates such as
  `env.js.template` included. These values carry no provider prefix, so the rule above cannot see
  them. A literal is HIGH; a `${VAR}`/`{{VAR}}`-style placeholder or a `process.env.X` reference is
  MEDIUM, because the secret ships once a deploy step or the bundler fills it. Publishable/anon/public
  names, names about a secret (`passwordResetUrl`, `passwordMinLength`), prose, short letters-only
  words (an i18n `password: "Passwort"`), public-by-design tokens (`pk.eyJ...`, `pk_live_...`), and an
  identifier-shaped value (`access_token`, `password-field`) under a name the secret word does not END
  (`ACCESS_TOKEN_KEY`, `passwordInputType`: a storage-key name or a flag) stay silent.

  **`runtime-config-env-dump`** (MEDIUM): a Dockerfile or entrypoint script step that writes the WHOLE
  environment (`printenv`/`env`/`export -p` piped or redirected, `jq -n env`,
  `JSON.stringify(process.env)`) into a `.js` file, or a `.json` file on a served path. Every secret
  the container holds becomes public. An allowlist filter between the dump and the file
  (`printenv | grep '^VITE_'`, `awk -F= '/^VITE_/'`) or a names-only `cut -d= -f1` is the safe shape
  and stays silent; `grep -v` is a denylist and still fires, and so does a filter AFTER the file
  (`env | tee env.js | grep VITE`). Unfiltered `envsubst` is not flagged: it fills only the variables
  the template names, and the rule above reads the template.

**OWASP mapping:** OWASP:A02 (Cryptographic Failures — exposed credential). CWE-798 (Use of Hard-coded
Credentials).

**Committed bundles:** `client-side-secret-literal/provider-key-in-committed-bundle` (high) reads the
`.js`, `.mjs` and `.cjs` files of a `dist/` or `build/` folder that no `.gitignore` covers, because the
shared walker never enters those folders and a key can outlive the source that held it. It uses the
same bounded folder look as the committed-source-map rule in `vite_sourcemap_prod` (root or up to two
levels down, 2000 files per folder), reads the first 2 MiB of each file, and reports at most ten per
folder and one per provider per file. Google `AIza` keys are skipped (a Firebase web key is public by
design and the source rule's context check cannot run on minified code), and so is any match containing
`EXAMPLE` (the documented AWS sample key). `committed-bundle-scan-truncated` (info) says so when a cap
was hit, so a cut-short look never reads as a clean one.

**False-negative scope:** only the listed prefixes are matched (a bespoke/internal token shape is not),
and a bundle that is gitignored, or that sits deeper than two levels, is not read. Use `gitleaks` for
entropy-based coverage of arbitrary secret shapes.

**Suppress:** `// security: allow-client-side-secret` anywhere in a file silences this check for that file
(e.g. an intentionally-fake key in a fixture the linters don't already exclude).
"""
from __future__ import annotations

import re
from bisect import bisect_right
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity
from agentsec.walk import is_gitignored

from .base import (
    CanaryPlant,
    Guard,
    comment_dialect_for,
    is_nonproduct_path,
    iter_dockerfiles,
    iter_files,
    iter_files_named,
    pragma_present,
    read,
    read_bytes_prefix,
    rel,
    strip_js_comments,
)
from .vite_sourcemap_prod import _BUILD_MAX_FILES, _find_build_dirs

_PRAGMA = "security: allow-client-side-secret"

_STANDARDS = ["OWASP:A02", "CWE-798"]

_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx")

# High-confidence provider secret prefixes. Each requires a long, key-shaped body so an ordinary
# hyphenated identifier / CSS class ("sk-loading-spinner") cannot match, and a left boundary so an
# identifier that merely ends in the prefix (`myAKIA`) does not. Deliberately NOT bare `sk-` (too
# collision-prone with BEM/skeleton class names) — only the structured `sk-proj-`/`sk-ant-` forms.
# The Slack alternative is anchored to Slack's real numeric-ID structure (two/three digit groups then
# a long alnum secret), NOT a bare `xox?-<hyphenated-run>` — a word-slug like `xoxp-not-a-real-token`
# is not a token and must not match (#488 review).
_PROVIDER_KEY = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-proj-[A-Za-z0-9_-]{20,}"                      # OpenAI project key (Wiz example)
    r"|sk-ant-[A-Za-z0-9_-]{20,}"                      # Anthropic key
    r"|AKIA[0-9A-Z]{16}"                               # AWS access key id
    # AWS's other credential ids (as gitleaks' `aws-access-token`): ASIA is a temporary access key id,
    # ABIA an STS service bearer token id, ACCA a context-specific credential id. Exact length and
    # base32 alphabet, since `ASIA` also starts ordinary upper-case words.
    r"|(?:ASIA|ABIA|ACCA)[A-Z2-7]{16}(?![0-9A-Za-z_])"
    r"|gh[posur]_[A-Za-z0-9]{36}"                      # GitHub PAT / OAuth / server / user / refresh token
    r"|AIza[0-9A-Za-z_-]{35}"                          # Google API key
    r"|xox[baprs]-[0-9]{9,}-[0-9]{9,}(?:-[0-9]{9,})?-[0-9A-Za-z]{20,}"  # Slack token (numeric IDs + secret)
    r"|glpat-[A-Za-z0-9_-]{20}"                        # GitLab personal access token
    r"|SK[a-z0-9]{32}\b"                               # Twilio API key (eslint-plugin-no-secrets)
    r"|https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+"  # Slack webhook
    # (trufflehog cross-check, 2026-11-04) — mirrors the same 5-provider widening
    # made to hardcoded-llm-provider-key, the Python/Go sibling of this guard.
    r"|pcsk_[A-Za-z0-9]{5,6}_[A-Za-z0-9]{63}"          # Pinecone key
    r"|r8_[A-Za-z0-9_-]{37}"                           # Replicate key
    r"|gsk_[A-Za-z0-9]{52}"                            # Groq key
    r"|lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}"       # LangSmith key
    r"|sbp_[a-z0-9]{40}"                               # Supabase personal access token
    r")"
)

# Map a matched token to a human provider label. Two distinct-provider keys on one line share the
# line-level `file:lineno` location, so without a differing message they collapse to one fingerprint;
# naming the provider both improves the finding and keeps the two distinct (#488 review, multi-secret line).
def _provider_label(token: str) -> str:
    # OpenAI and Anthropic are SEPARATE labels. Collapsing them to one string meant two distinct
    # leaked keys on the same line produced byte-identical messages at the same `file:lineno`, so
    # they shared one fingerprint — the triage/exceptions layers then treated them as a single
    # finding and waiving one waived the other (#488 review).
    if token.startswith("sk-proj-"):
        return "OpenAI"
    if token.startswith("sk-ant-"):
        return "Anthropic"
    if token.startswith(("AKIA", "ASIA", "ABIA", "ACCA")):
        return "AWS"
    if token.startswith(("ghp_", "gho_", "ghs_", "ghu_", "ghr_")):
        return "GitHub"
    if token.startswith("AIza"):
        return "Google"
    if token.startswith("xox"):
        return "Slack"
    if token.startswith("glpat-"):
        return "GitLab"
    if token.startswith("SK"):
        return "Twilio"
    if token.startswith("https://hooks.slack.com/"):
        return "Slack webhook"
    if token.startswith("pcsk_"):
        return "Pinecone"
    if token.startswith("r8_"):
        return "Replicate"
    if token.startswith("gsk_"):
        return "Groq"
    if token.startswith("lsv2_"):
        return "LangSmith"
    if token.startswith("sbp_"):
        return "Supabase"
    return "provider"


# --- public browser keys (allowlist) -----------------------------------------------------------
# `AIza[0-9A-Za-z_-]{35}` is the exact shape of a Firebase WEB `apiKey` and a Google Maps JS
# BROWSER key. Google documents both as non-secret and REQUIRED in client code — they identify the
# project, and access is controlled by API-key restrictions and Firebase Security Rules, not by
# secrecy. Firing HIGH with "Rotate the exposed key immediately" gave every React+Firebase app an
# unfixable finding in a CI gate (#488 review). Same precedent as the public-OAuth-client-ID
# allowlist in the round-2 backlog.
#
# The allowlist is CONTEXT-SCOPED, not blanket: a bare `AIza…` with no Firebase/Maps wiring nearby
# is still reported, because a server-side Google API key pasted into client JS is a real leak.
_PUBLIC_GOOGLE_CONTEXT = re.compile(
    r"firebase|authDomain|messagingSenderId|storageBucket|initializeApp"
    r"|maps\.googleapis|google-maps|googlemaps|@react-google-maps|places|geocod",
    re.IGNORECASE,
)
# How far around the key to look for that wiring — a Firebase config object is a handful of lines.
_CONTEXT_WINDOW = 6

# The token must additionally BE THE VALUE of an api-key-named binding. Proximity alone was not
# enough: the window is +/- 6 lines, so a genuinely unrelated Google **server** key sitting a few
# lines below a legitimate Firebase config inherited the exemption and produced ZERO findings
# (#488 second-pass review, B3). That is the worst direction for this guard, because the whole
# point of the allowlist is to spare a PUBLIC identifier, not to blanket the neighbourhood.
#
# `gcpServerKey = "AIza…"` does not match this, so it is reported. `apiKey: "AIza…"` does.
#
# BROWSER-EXPLICIT binding names: either a bundler-public env prefix (`NEXT_PUBLIC_`/`REACT_APP_`/
# `VITE_` are compiled into the client bundle BY DEFINITION — the name asserts the value is public)
# or the Maps JS loader's own prop name (`googleMapsApiKey` is `useJsApiLoader`'s parameter). The
# name alone establishes which SIDE the key lives on, so weak topical context is enough.
# It is a PREFIX RULE, not an enumeration: `VITE_GOOGLE_MAPS_API_KEY` (the conventional Vite spelling)
# and `REACT_APP_GOOGLE_MAPS_API_KEY` are public for exactly the reason `NEXT_PUBLIC_GOOGLE_MAPS_API_KEY`
# is, so listing names one by one made the side depend on which bundler the app happened to use — the
# two unlisted spellings fell through to the AMBIGUOUS branch and fired HIGH, unfixable in a CI gate
# (#488 re-gate, F1). Any bundler-public prefix on any `*API_KEY` name asserts the side.
_BROWSER_KEY_BINDING = re.compile(
    r"""["']?(?:googleMapsApiKey|mapsApiKey"""
    r"""|(?:NEXT_PUBLIC|REACT_APP|VITE|PUBLIC|GATSBY|EXPO_PUBLIC)_[A-Z0-9_]*API_KEY)["']?"""
    r"""\s*[:=]\s*["'`]?$""",
    re.IGNORECASE,
)
# `GOOGLE_MAPS_API_KEY` names the PRODUCT but not the SIDE. Without a bundler-public prefix it is
# equally the conventional name for a SERVER-side Geocoding / Places-Web-Service key — a key Google
# documents as secret and IP-restricted. Accepting it on a topical word (`const mode = "places"`)
# downgraded such a key below the gate (#488 gate, H7), so it needs STRUCTURAL Google-client
# evidence in the file, not a word.
_AMBIGUOUS_KEY_BINDING = re.compile(
    r"""["']?GOOGLE_MAPS_API_KEY["']?\s*[:=]\s*["'`]?$""",
    re.IGNORECASE,
)
# The GENERIC `apiKey` name, which is also what a developer calls a genuinely secret Google key.
# Accepting it on proximity alone failed open: `const apiKey = "AIza…"` under a comment mentioning
# "geocoding" was downgraded to `info`, hiding an unrestricted SERVER key below the gate (#488
# agentic gate). It is accepted only with STRUCTURAL corroboration — a sibling Firebase config field
# in the same object — never on a context word.
_GENERIC_KEY_BINDING = re.compile(r"""["']?(?:apiKey|api_key)["']?\s*[:=]\s*["'`]?$""", re.IGNORECASE)
_FIREBASE_SIBLING = re.compile(
    r"authDomain|projectId|messagingSenderId|storageBucket|appId|measurementId", re.IGNORECASE
)
# STRUCTURAL evidence of a Google client integration: an import, a loader call, or the API host.
# Distinguished from the topical words in `_PUBLIC_GOOGLE_CONTEXT` (`places`, `geocod`, ...) which can
# appear in a comment about anything and are therefore no evidence about the KEY. The generic `apiKey`
# name is accepted on a STRONG marker or a Firebase sibling, never on a topical word — that
# combination is what downgraded an unrestricted server key below the gate.
# `getAuth(` is deliberately ABSENT: it is Clerk's and NextAuth's spelling at least as often as
# Firebase's (`getAuth(req)`), so it is not Google-specific evidence — it measured a Google SERVER
# key next to a Clerk call down from `high` to `info` (#488 gate, H2). `firebase/` (the modular SDK's
# import namespace: `firebase/app`, `firebase/auth`, `firebase/firestore`) is Google-specific and
# covers what `getAuth(` was reaching for.
_STRONG_GOOGLE_CONTEXT = re.compile(
    r"@react-google-maps|maps\.googleapis|useJsApiLoader|new\s+Loader\s*\(|"
    r"initializeApp|firebase/|getFirestore|@googlemaps/",
    re.IGNORECASE,
)
# Google's own documented Maps spelling is a `?key=`/`&key=` query parameter on the script URL, not a
# named binding at all. Requiring a binding made that legitimate BROWSER key fire HIGH, i.e. the exact
# unfixable-CI-finding class the allowlist exists to prevent (#488 agentic gate).
#
# The URL must be Google's documented Maps **JavaScript API** endpoint — host AND path. A bare
# `[?&]key=$` identified NOTHING about the URL: it matched a query parameter named `key` on any host,
# so an internal `billing…/admin?key=AIza…` in a Firebase file, and even Google's own SERVER-side
# `maps/api/geocode/json?...&key=AIza…` Web Service URL, were handed back as public (#488 gate, H1).
# `[^"'`\s]*` keeps the host+path and the `key=` inside ONE unbroken URL token — a quote, a backtick
# or whitespace between them means they are not the same URL — and the leading `//` requires the host
# to be the URL's AUTHORITY (`https://maps.googleapis.com/...` or the protocol-relative form), not the
# same string appearing as a path segment or a query VALUE somewhere else.
# IGNORECASE like every other pattern here: URL scheme and host are case-insensitive (RFC 3986 §3.2.2),
# so `//MAPS.GOOGLEAPIS.COM/...` is the same endpoint. Without the flag this was the guard's only
# case-sensitive regex and an upper-cased host regressed the key to HIGH (#488 re-gate, F6).
_MAPS_URL_KEY = re.compile(
    r"(?:https?:)?//maps\.googleapis\.com/maps/api/js\b[^\"'`\s]*[?&]key=$", re.IGNORECASE
)

# How many bracket levels around the token count as "the same expression" — enough for
# `{ apiKey: … }` (1) nested in `initializeApp(…)` / `new Loader(…)` (2). Deeper nesting than this
# fails CLOSED: `initializeApp({ a: { b: { apiKey: … } } })` never reaches the callee, so the key
# stays HIGH (#488 re-gate, F9). That is the correct direction and it is listed in the design doc's
# residuals rather than left to be rediscovered.
_SCOPE_LEVELS = 2
# Hard bound on the bracket walk, in characters. It bounds the two WALKS, not the whole call — the
# `"\n".join(lines)` below is O(file) on every call, so this is NOT O(1) per match (the earlier
# comment claimed it was; measured per-match cost still rises with file size — #488 re-gate, F5).
# What it does buy is the pathological case: a single object literal of 400 `apiKey` FIELDS (not 400
# plain fields — with one key among plain fields the walk is already trivial) went 1.38s -> 0.15s.
# A config that needs more than this to find its own brackets is not the shape being corroborated,
# and hitting the bound yields LESS scope, i.e. fails CLOSED (the key stays HIGH) — see
# `_statement_slice`, which is what makes that true.
_MAX_SCOPE_CHARS = 4000


def _statement_slice(struct: str, text: str, pos: int) -> str:
    """The single STATEMENT containing position `pos` — from the nearest preceding unbracketed `;` or
    newline to the nearest following one.

    `struct` is the STRUCTURE view (comments and string CONTENTS blanked, offsets preserved); `text`
    is the real source. Boundaries are found in `struct` so nothing inside a string literal can be
    mistaken for structure, and the slice is taken from `text` so real content — including a quoted
    object key like `"authDomain"` — is still there to corroborate.

    Narrower than the token's line on purpose: returning the whole line let a neighbouring statement
    that merely shares the line vouch for the token (#488 re-gate, F4), and made the
    `_MAX_SCOPE_CHARS` bound able to fail OPEN by yielding a slice wider than the bracket scope (F2).

    Total: never raises. `pos` is clamped into range."""
    pos = max(0, min(pos, len(struct)))
    depth, i = 0, pos - 1
    while i >= 0:                                      # left to the statement's start
        c = struct[i]
        if c in ")}]":
            depth += 1
        elif c in "({[":
            if depth == 0:
                break                                  # an enclosing opener — not our statement
            depth -= 1
        elif depth == 0 and (c == ";" or c == "\n"):
            break
        i -= 1
    lo = i + 1
    depth, j = 0, pos
    while j < len(struct):                             # right to the statement's end
        c = struct[j]
        if c in "({[":
            depth += 1
        elif c in ")}]":
            if depth == 0:
                break                                  # an enclosing closer — not our statement
            depth -= 1
        elif depth == 0 and (c == ";" or c == "\n"):
            break
        j += 1
    return text[lo:j]


def _enclosing_expression(struct: str, text: str, pos: int) -> str:
    """The innermost `_SCOPE_LEVELS` bracket levels enclosing `text[pos]`, plus the callee name in
    front of them — i.e. `{ apiKey: …, authDomain: … }` or `initializeApp({ apiKey: … })`.

    A ±N-line window is the wrong unit for corroborating a GENERIC name: it lets a file-level
    `import … from "firebase/app"` or a neighbouring config object vouch for an unrelated top-level
    `const apiKey = …`. The token's own syntactic container is the right unit.

    **Structure is read from `struct`, never from `text`.** `struct` is
    `strip_js_comments(src, strip_strings=True)` — offset-preserving, and it already models regex
    literals and template literals, which is the entire reason this guard no longer carries its own
    scanner. Three consecutive rounds of hand-rolled lexing each reopened the same fail-open on the
    next unmodelled construct: a brace inside a string (fixup gate C1), then a quote inside a `/…/`
    regex, then an unterminated backtick reaching EOF (re-gate C1/C2). Guards use the shared helper.

    The slice comes from `text` so real content still corroborates — `_FIREBASE_SIBLING` matches
    object KEY names, and `{ "authDomain": … }` with quoted keys is ordinary JavaScript, so reading
    the blanked view here would stop legitimate Firebase configs vouching for their own key and fire
    HIGH on every one of them.

    Total: never raises. `pos` is clamped; an unbalanced bracket or the `_MAX_SCOPE_CHARS` bound just
    yields a narrower slice — which fails closed."""
    if not struct:
        return ""
    pos = max(0, min(pos, len(struct)))
    start = pos
    for _ in range(_SCOPE_LEVELS):
        depth, i, floor = 0, start - 1, max(0, start - _MAX_SCOPE_CHARS)
        while i >= floor:                              # walk left to the nearest UNMATCHED opener
            c = struct[i]
            if c in ")}]":
                depth += 1
            elif c in "({[":
                if depth == 0:
                    break
                depth -= 1
            i -= 1
        if i < floor or i < 0:
            break                                      # top level (or out of budget) — no bracket
        start = i
    if start == pos:
        return _statement_slice(struct, text, pos)
    head = start                                       # include the callee: `initializeApp` in `(`
    while head > 0 and (struct[head - 1].isalnum() or struct[head - 1] in "_.$ \t"):
        head -= 1
    depth, j, ceiling = 0, start, min(len(struct), start + _MAX_SCOPE_CHARS)
    while j < ceiling:                                 # walk right to the matching closer
        c = struct[j]
        if c in "({[":
            depth += 1
        elif c in ")}]":
            depth -= 1
            if depth == 0:
                break
        j += 1
    return text[head : j + 1]


def _is_public_browser_key(
    token: str, lines: list[str], index: int, col: int, scope: str
) -> bool:
    """True if an `AIza…` match is a PUBLIC Firebase/Maps browser key. Total: never raises.

    **Invariant:** the allowlist may only spare a token that something actually IDENTIFIES as
    Google's documented public browser key — a host+path, a name that asserts which side it lives on,
    or the token's own enclosing structure. Never a topical word in the neighbourhood: `places` /
    `geocod` in a nearby line says nothing about THIS key, and an allowlist that reads the
    neighbourhood spares the neighbourhood, not the identifier.

    Four accepted shapes, of deliberately different strictness because they carry different evidence:

      * Google's documented Maps **JavaScript API** script URL (`maps.googleapis.com/maps/api/js…
        ?key=…`) — host + path identify the endpoint, and it is browser-only, so it needs nothing else;
      * a BROWSER-EXPLICIT binding name (`googleMapsApiKey`, `NEXT_PUBLIC_FIREBASE_API_KEY`) — the
        name asserts the key ships to the client; a weak topical context word confirms the product;
      * the AMBIGUOUS `GOOGLE_MAPS_API_KEY` (equally a server-side Geocoding key's name) — needs
        STRUCTURAL Google-client evidence in the file, not a word;
      * the GENERIC `apiKey` name — needs a Firebase sibling (`authDomain`, `projectId`, …) or a
        structural marker in the token's OWN ENCLOSING EXPRESSION, never in a line window."""
    if not token.startswith("AIza"):
        return False
    line = lines[index] if index < len(lines) else ""
    prefix = line[:col]
    lo = max(0, index - _CONTEXT_WINDOW)
    window = "\n".join(lines[lo : index + _CONTEXT_WINDOW + 1])

    if _MAPS_URL_KEY.search(prefix) is not None:
        return True                                    # the host+path IS the identification
    if _BROWSER_KEY_BINDING.search(prefix) is not None:
        return _PUBLIC_GOOGLE_CONTEXT.search(window) is not None
    if _AMBIGUOUS_KEY_BINDING.search(prefix) is not None:
        return _STRONG_GOOGLE_CONTEXT.search(window) is not None
    if _GENERIC_KEY_BINDING.search(prefix) is not None:
        # SAME-EXPRESSION corroboration only. A ±6-line window blankets the neighbourhood: a
        # `firebase/app` import, or a legitimate Firebase config object a few lines up, exempted an
        # unrelated SERVER key that happened to use the same generic name (#488 gate, H2).
        return (
            _FIREBASE_SIBLING.search(scope) is not None
            or _STRONG_GOOGLE_CONTEXT.search(scope) is not None
        )
    return False


# --- runtime config served to the browser ------------------------------------------------------
# A runtime config script (`public/env.js`, `window.__ENV__ = {...}`, an inline `<script>` in
# `index.html`) is how a static front end reads deploy-time settings without a rebuild. Everything in
# it is served to every visitor, so a SECRET-NAMED key there is public whatever its value looks like.
# The provider-prefix rule above already reads these files; these rules cover the values that carry
# no provider prefix (a JWT signing secret, a database password, a service-role key).
_RULE_RUNTIME_KEY = "client-side-secret-literal/runtime-config-secret-key"
_RULE_ENV_DUMP = "client-side-secret-literal/runtime-config-env-dump"

# A committed build folder. The shared walker never enters `dist/` or `build/`, so the source rules
# above cannot see a key that only exists in the generated bundle (the source was cleaned, the old
# build was not, or the key came from a build-time env). This rule makes its own bounded look, using
# the same folder discovery and caps as the committed-source-map rule in `vite_sourcemap_prod`.
_RULE_BUNDLE_KEY = "client-side-secret-literal/provider-key-in-committed-bundle"
_RULE_BUNDLE_TRUNCATED = "client-side-secret-literal/committed-bundle-scan-truncated"
_BUNDLE_SUFFIXES = (".js", ".mjs", ".cjs")
_BUNDLE_MAX_BYTES = 2 * 1024 * 1024  # read per bundle file; a minified bundle is often one long line
_BUNDLE_MAX_FINDINGS = 10  # per build folder
_BUNDLE_CUT_FINDINGS = "more keys than the per-folder finding cap"

# Assigning an object literal to a browser global: `window.__ENV__ = {`, `window["_env_"] = {`,
# `globalThis.config = {`, also wrapped in `Object.freeze(`. Matched in the structure view, where a
# quoted name is blanked to spaces. `window` alone makes the file browser code, so the global's name
# is not narrowed: a secret in ANY window-global object literal ships to every visitor.
_BROWSER_GLOBAL_OBJECT = re.compile(
    r"""(?<![\w$.])(?:window|self|globalThis)\s*(?:\.\s*[A-Za-z_$][\w$]*|\[\s*["'][\w$ ]+["']\s*\])"""
    r"""\s*=\s*(?:Object\s*\.\s*freeze\s*\(\s*)?\{"""
)
# The member-assignment form: `window.env.JWT_SECRET = "..."` sets one key of a browser global.
_BROWSER_GLOBAL_MEMBER = re.compile(
    r"""(?<![\w$.])(?:window|self|globalThis)\s*\.\s*[A-Za-z_$][\w$]*\s*\.\s*([A-Za-z_$][\w$]*)\s*=(?!=)\s*"""
    r"""(?:"([^"\n]*)"|'([^'\n]*)'|`([^`\n]*)`|((?:process\.env|import\.meta\.env)\.[A-Za-z_$][\w$]*))"""
)
# A config script under a served folder by NAME (`public/env.js`, `static/runtime-config.js`), whose
# object is a plain top-level binding or default export rather than a window global.
_SERVED_DIRS = frozenset({"public", "static", "www", "wwwroot"})
_SERVED_CONFIG_NAME = re.compile(
    r"^(?:env|_env|__env|env-config|env_config|runtime-config|runtime_config|runtime-env|config|"
    r"app-config|app_config|appconfig|settings)(?:\.[\w-]+)?\.js(?:\.template|\.tmpl)?$",
    re.IGNORECASE,
)
_TOPLEVEL_OBJECT = re.compile(r"(?:\b(?:var|let|const)\s+[A-Za-z_$][\w$]*|\bexport\s+default)\s*=?\s*\{")
# Template suffixes a deploy step fills (`env.js.template` + envsubst). The walk keys on suffix, so
# these are collected beside the `.js` files and kept only when their stem is a `.js` name.
_TEMPLATE_SUFFIXES = (".template", ".tmpl")
# Inline `<script>` bodies are found by `_inline_scripts`, not one `<script\b[^>]*>(.*?)</script>`
# regex: that retried from every `<script` and each failed try read to the end of the file, so a page
# of unclosed `<script>` tags cost O(N^2).
_SCRIPT_OPEN = re.compile(r"<script\b", re.IGNORECASE)
_SCRIPT_CLOSE = re.compile(r"</script\s*>", re.IGNORECASE)


def _inline_scripts(text: str) -> list[tuple[int, str]]:
    """`(offset, body)` of each inline `<script>...</script>` in HTML `text`. Stops at the first open
    tag with no `>` or no closing tag after it: nothing later can close either."""
    out: list[tuple[int, str]] = []
    pos = 0
    while (m := _SCRIPT_OPEN.search(text, pos)) is not None:
        gt = text.find(">", m.end())
        if gt == -1:
            break
        close = _SCRIPT_CLOSE.search(text, gt + 1)
        if close is None:
            break
        out.append((gt + 1, text[gt + 1:close.start()]))
        pos = close.end()
    return out


def _line_starts(text: str) -> list[int]:
    """Offset of the first character of each line, for a bisect from an offset to its line."""
    starts = [0]
    i = text.find("\n")
    while i != -1:
        starts.append(i + 1)
        i = text.find("\n", i + 1)
    return starts


# One `key: value` pair. The key may be quoted; the value is a one-line string literal or a bundler
# env reference (which the bundler inlines, so it ships too).
_PAIR = re.compile(
    r"""(?:^|[{,\s])["']?([A-Za-z_$][\w$-]*)["']?\s*:\s*"""
    r"""(?:"([^"\n]*)"|'([^'\n]*)'|`([^`\n]*)`|((?:process\.env|import\.meta\.env)\.[A-Za-z_$][\w$]*))"""
)
# Secret-shaped key names, matched on the name lowercased with `_`/`-` removed.
_SECRET_NAME = re.compile(
    r"secret|password|passwd|privatekey|servicerole|serviceaccountkey|signingkey|encryptionkey"
    r"|masterkey|adminkey|apitoken|authtoken|accesstoken|refreshtoken|bearertoken|databaseurl|dburl"
    r"|connectionstring|connstr|accesskey(?!id)"
)
# Names that carry a secret-shaped word but name something public or something ABOUT the secret:
# a publishable/anon key, a password-reset URL, a minimum length, a form label.
_NOT_SECRET_NAME = re.compile(r"public|publishable|anon|sitekey|clientid")
_ABOUT_SECRET_SUFFIX = re.compile(
    r"(?:url|uri|path|route|endpoint|link|page|length|len|min|max|policy|rules|label|text|title"
    r"|placeholder|hint|message|msg|regex|pattern|field|enabled|required|visible|strength)$"
)
# The secret word ENDS the name (a trailing `key` allowed after secret/password/service-role):
# `JWT_SECRET`, `JWT_SECRET_KEY`, `DB_PASSWORD`, `SERVICE_ROLE_KEY`, `MAPBOX_ACCESS_TOKEN`. A name
# where something else follows the word (`ACCESS_TOKEN_KEY`, `REFRESH_TOKEN_STORAGE_KEY`,
# `passwordInputType`, `SECRET_SANTA`) only CONTAINS it, so an identifier-shaped value there is read
# as a storage-key name or a flag, not a secret (`_identifier_like`).
_SECRET_HEAD = re.compile(
    r"(?:(?:secret|password|passwd|servicerole)(?:key)?|privatekey|serviceaccountkey|signingkey"
    r"|encryptionkey|masterkey|adminkey|apitoken|authtoken|accesstoken|refreshtoken|bearertoken"
    r"|accesskey)$"
)
_IDENT_SEP = re.compile(r"[._:-]")
# Tokens that are public by design whatever the key is called: a Mapbox public token (`pk.eyJ...`;
# its secret twin is `sk.`) and a Stripe/Clerk publishable key (`pk_live_`, `pk_test_`).
_PUBLIC_TOKEN = re.compile(r"pk(?:\.eyJ|_live_|_test_)")
_DB_URL_NAME = re.compile(r"databaseurl|dburl|connectionstring|connstr")
_URL_WITH_CREDENTIALS = re.compile(r"://[^/\s:@]+:[^@\s]+@")
# A value a deploy step fills in later: envsubst/shell `${X}`/`$X`, mustache `{{X}}`, `%X%`, `__X__`,
# `<X>`. The SLOT still ships its secret to the browser once filled, so it is reported, at medium.
_PLACEHOLDER = re.compile(r"^(?:\$\{?\w+\}?|\{\{\s*[\w.]+\s*\}\}|%\w+%|__[A-Z0-9_]+__|<[^<>]+>)$")
# Obvious dummies: the slot is there, the value is not real (yet). Bare words such as `password` are
# NOT here: `window.i18n = { password: "Password" }` is a translation, and the letters-only rule in
# `_classify_value` keeps it silent.
_DUMMY = re.compile(
    r"^(?:x{3,}|\*{3,}|\.{3}|your[-_ ]\S*|change[-_ ]?me|replace[-_ ]?me|placeholder|todo|tbd)$",
    re.IGNORECASE,
)
# A letters-only value this short is a word (a translation, a label), not a secret. A real secret has
# a digit or a symbol, or is long.
_WORD_MAX = 20


def _secret_named(key: str) -> bool:
    k = key.lower().replace("_", "").replace("-", "")
    if not _SECRET_NAME.search(k) or _NOT_SECRET_NAME.search(k):
        return False
    return _DB_URL_NAME.search(k) is not None or _ABOUT_SECRET_SUFFIX.search(k) is None


def _identifier_like(value: str) -> bool:
    """A storage-key name or a flag rather than a secret: two or more words joined by `_`, `-`, `.`
    or `:`, the first letters-only and the rest letters-only or a short version tail
    (`access_token`, `password-field`, `app.access_token.v1`, `enabled-true-1`). A digit run longer
    than two (`canary-signing-secret-0123`, `pw-123456789`) is not identifier-shaped."""
    parts = _IDENT_SEP.split(value)
    if len(parts) < 2 or not parts[0].isalpha():
        return False
    return all(p.isalpha() or (0 < len(p) <= 2 and p.isalnum()) for p in parts[1:])


_BRACE = re.compile(r"[{}]")


def _object_span(struct: str, open_idx: int) -> int:
    """Index of the `}` closing the `{` at `open_idx`, read in the STRUCTURE view (strings and
    comments blanked) so a brace inside a value cannot end the object early. Unbalanced -> end of
    text, which reads the rest of the file: a config script is one object, so that over-reads at
    most the file the object is already in."""
    depth = 0
    for m in _BRACE.finditer(struct, open_idx):
        if m.group() == "{":
            depth += 1
        else:
            depth -= 1
            if depth == 0:
                return m.start()
    return len(struct)


def _classify_value(key: str, literal: str | None, env_ref: str | None) -> Severity | None:
    """`high` for a real-looking secret value, `medium` for a slot a deploy step or the bundler fills
    (still shipped once filled), None for a value that is not a secret (empty, prose, a URL)."""
    if env_ref is not None:
        return "medium"
    value = (literal or "").strip()
    if not value:
        return None
    if _PLACEHOLDER.match(value) or _DUMMY.match(value):
        return "medium"
    k = key.lower().replace("_", "").replace("-", "")
    if _DB_URL_NAME.search(k):
        return "high" if _URL_WITH_CREDENTIALS.search(value) else None
    if any(c.isspace() for c in value) or len(value) < 8:
        return None
    if value.isalpha() and len(value) < _WORD_MAX:
        return None
    if _PUBLIC_TOKEN.match(value):
        return None
    if _SECRET_HEAD.search(k) is None and _identifier_like(value):
        return None
    return "high"


def _runtime_config_hits(text: str, *, served_config: bool) -> list[tuple[int, str, Severity]]:
    """`(offset, key, severity)` for each secret-named pair inside a browser-served config object in
    JS `text`. `served_config` also accepts a top-level binding or default export (the file is a
    named config script under a served folder)."""
    stripped = strip_js_comments(text)
    struct = strip_js_comments(text, strip_strings=True)
    opens = [m.end() - 1 for m in _BROWSER_GLOBAL_OBJECT.finditer(struct)]
    if served_config:
        opens += [m.end() - 1 for m in _TOPLEVEL_OBJECT.finditer(struct)]
    hits: list[tuple[int, str, Severity]] = []
    seen: set[int] = set()
    read_to = -1
    for start in sorted(set(opens)):
        if start <= read_to:
            # Inside an object already read (a nested global, or every open after an unbalanced one,
            # whose span runs to the end of text): its pairs were read with that object. Re-reading
            # each one made `window.x = {` repeated N times cost O(N^2) (#1261 review, M2).
            continue
        end = _object_span(struct, start)
        read_to = end
        for m in _PAIR.finditer(stripped, start, end + 1):
            k0 = m.start(1)
            # A key-shaped run INSIDE a string value is blanked in the structure view; a quoted key is
            # blanked too, but its opening quote sits right before it.
            if k0 in seen or (struct[k0] == " " and stripped[k0] != " " and stripped[k0 - 1] not in "\"'"):
                continue
            key = m.group(1)
            if not _secret_named(key):
                continue
            literal = next((g for g in (m.group(2), m.group(3), m.group(4)) if g is not None), None)
            severity = _classify_value(key, literal, m.group(5))
            if severity is not None:
                seen.add(m.start(1))
                hits.append((m.start(1), key, severity))
    for m in _BROWSER_GLOBAL_MEMBER.finditer(stripped):
        if struct[m.start()] == " " or not _secret_named(m.group(1)):
            continue  # blanked in the structure view: the text is inside a string
        literal = next((g for g in (m.group(2), m.group(3), m.group(4)) if g is not None), None)
        severity = _classify_value(m.group(1), literal, m.group(5))
        if severity is not None and m.start(1) not in seen:
            seen.add(m.start(1))
            hits.append((m.start(1), m.group(1), severity))
    hits.sort()
    return hits


# --- whole environment dumped into a served file -----------------------------------------------
# `printenv > /usr/share/nginx/html/env.js` in an entrypoint writes EVERY variable the container
# holds, database password and signing keys included, into a file the web server hands to anyone.
# The safe shape filters to the public prefix (`printenv | grep '^VITE_'`) or names each variable.
# Unfiltered `envsubst < env.js.template` is NOT a dump: it fills only the variables the template
# names, so the template itself is what to read, and the runtime-config rule above reads it.
_ENV_DUMP = re.compile(
    r"""(?:(?:^|[\s;&|(`"'])(?:printenv|env|export\s+-p)(?=\s*(?:[|>);&`"']|$))"""
    r"""|\bjq\s+(?:-\w+\s+)*-n\s+(?:'\$ENV'|"\$ENV"|\$ENV|env)\b"""
    r"""|JSON\.stringify\(\s*process\.env\s*[,)])"""
)
_SERVED_TARGET = re.compile(
    r"""(?:>>?|\btee\s+(?:-a\s+)?|writeFileSync\(\s*)\s*["']?([^\s"';|&)]+\.(?:js|json))\b"""
)
_SERVED_PATH_HINT = re.compile(r"html|public|static|www|dist|build|assets", re.IGNORECASE)
# A pipeline stage between the dump and its target that keeps only the public prefix (an allowlist
# `grep`, `sed -n`, an `awk` whose program is a `/^PREFIX/` or `$1 ~ /^PREFIX/` pattern), or only the
# NAMES (`cut -d= -f1`). Searched only BEFORE the target: `env | tee env.js | grep VITE` has already
# written everything by the time the grep runs.
_PIPE_FILTER = re.compile(
    r"\|\s*(?:grep\b(?![^|]*\s-(?:\w*v|-invert))|sed\s+-n\b"
    r"""|awk\s+(?:-F\s*\S+\s+)?['"]?(?:\$1\s*~\s*)?/\^"""
    r"|cut\s+(?:-d\s*\S+\s+)?-f\s*1(?![\d,-]))"
)
_SHELL_NAMES = ("docker-entrypoint*", "entrypoint", "entrypoint.*", "*.sh")


def _logical_shell_lines(text: str) -> list[tuple[int, str]]:
    """`(first_lineno, logical_line)` with backslash continuations joined and `#` comment lines
    dropped. Line numbers point at the logical line's first physical line."""
    out: list[tuple[int, str]] = []
    buf: list[str] = []
    first = 0
    for i, line in enumerate(text.splitlines(), 1):
        if not buf and line.lstrip().startswith("#"):
            continue
        if not buf:
            first = i
        if line.rstrip().endswith("\\"):
            buf.append(line.rstrip()[:-1])
            continue
        buf.append(line)
        out.append((first, " ".join(buf)))
        buf = []
    if buf:
        out.append((first, " ".join(buf)))
    return out


def _split_commands(line: str) -> list[str]:
    """Split a shell line on `&&`, `||` and `;`, but only outside quotes, `$( )` and a `( )`
    subshell, so `echo "x = $(jq -n env);" > env.js` and `(printenv; echo) > env.js` each stay one
    command with their redirect."""
    out: list[str] = []
    cur: list[str] = []
    quote = ""
    depth = 0
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == quote:
                quote = ""
            elif quote == '"' and line.startswith("$(", i):
                depth += 1
        elif c in "\"'":
            quote = c
        elif c == "(":  # a subshell, or the `(` of an unquoted `$(`
            depth += 1
        elif c == ")" and depth:
            depth -= 1
        elif depth == 0 and (line.startswith("&&", i) or line.startswith("||", i) or c == ";"):
            out.append("".join(cur))
            cur = []
            i += 1 if c == ";" else 2
            continue
        if quote == '"' and c == ")" and depth:
            depth -= 1
        cur.append(c)
        i += 1
    out.append("".join(cur))
    return out


def _env_dump_target(line: str) -> str | None:
    """The served file a whole-environment dump on this logical line writes, or None. Each `&&`/`;`
    command is read on its own so a dump in one command and a redirect in another never pair up."""
    for cmd in _split_commands(line):
        dump = _ENV_DUMP.search(cmd)
        if dump is None:
            continue
        target = _SERVED_TARGET.search(cmd, dump.start())
        if target is not None:
            if _PIPE_FILTER.search(cmd, dump.end(), target.start()):
                continue
            if _stdout_sent_elsewhere(cmd[dump.end():target.start()]):
                continue
            path = target.group(1)
        else:
            path = _write_call_target(cmd, dump.start())
            if path is None:
                continue
        if path.endswith(".js") or _SERVED_PATH_HINT.search(path):
            return path
    return None


def _stdout_sent_elsewhere(between: str) -> bool:
    """True when the dump's OWN stage (up to its first `;`, `|` or `)`) redirects stdout to another
    file before the served target: `(printenv > /tmp/debug.txt; echo x) > env.js` writes the dump to
    the debug file, not to `env.js`. A numbered redirect (`2>/dev/null`, `2>&1`) is not stdout."""
    for stop in ";|)":
        cut = between.find(stop)
        if cut != -1:
            between = between[:cut]
    return any(c == ">" and (i == 0 or not between[i - 1].isdigit()) for i, c in enumerate(between))


def _write_call_target(cmd: str, dump_start: int) -> str | None:
    """`fs.writeFileSync("/app/public/env.js", JSON.stringify(process.env))`: the target is the
    call's first argument, so it PRECEDES the dump. Paired only within that one call (no `)` or `;`
    between the path and the dump), so a write and an unrelated `console.log(JSON.stringify(
    process.env))` on the same `node -e` line never pair."""
    last = None
    for m in _SERVED_TARGET.finditer(cmd, 0, dump_start):
        if m.group().startswith("writeFileSync"):
            last = m
    if last is None:
        return None
    between = cmd[last.end():dump_start]
    return None if ")" in between or ";" in between else last.group(1)


class ClientSideSecretLiteralGuard(Guard):
    id = "client-side-secret-literal"
    title = "Hardcoded provider API-key / secret literal in client-side JavaScript"
    area = "Secrets"
    attack_stage = "credentials"

    # components/api_client.js: an OpenAI project key literal in client JS -> fires
    # client-side-secret-literal/hardcoded-api-key-literal.
    # components/firebase_config.js: a Firebase WEB apiKey inside its own config object -> fires
    # client-side-secret-literal/public-browser-key (the ALLOWLIST path, at `info`). A second plant
    # for the same guard on purpose: the HIGH rule above proves a real secret is still caught, this
    # one proves the public-key DOWNGRADE still happens, so `doctor --canary` covers both directions
    # of a guard whose two regressions were both silent flips between them (#488 gate, H6).
    # Load-bearing: the `authDomain`/`projectId` siblings must stay in the SAME object literal as
    # `apiKey` — they are what corroborates the generic name; a nearby line would not, by design.
    # The key body is exactly `AIza` + 35 `[0-9A-Za-z_-]` chars.
    # components/gcp_server_key.js: the WIDENING plant — an `AIza` key that must stay HIGH, and the
    # SOLE producer of `google-key-not-public`, which is what lets `doctor --canary` see an allowlist
    # that starts sparing too much (#488 re-gate F3, corrected in the fixup gate C2).
    #
    # Every character here is load-bearing, and the first version of this plant was NOT:
    #   * the binding must be the GENERIC `apiKey`, so the token actually travels the allowlist's
    #     generic path (sibling + enclosing-scope corroboration). The first version bound it to
    #     `gcpServerKey`, which matches none of the four shapes `_is_public_browser_key` tests, so it
    #     was HIGH unconditionally and no regex change could ever move it — it caught only a total
    #     bypass of the function, which is not a regression anyone would actually ship.
    #   * the `firebaseConfig` above it is the BAIT: it must sit in a DIFFERENT statement, so the
    #     corroboration is out of scope today. If the scope unit ever widens back to a line window
    #     (H2) or a stray brace re-opens the walk (C1), this config vouches for the key below, the
    #     key drops to `info`, and the rule dies -> DEAD.
    #   * it must stay the ONLY high `AIza` plant. Two of them would share the rule id and keep it
    #     alive when only one is wrongly spared — the same exists-over-rule-sets blindness this plant
    #     exists to fix, one level down.
    #   * the `"}"` in the same statement is not decoration: it is the C1 shape. If the structure
    #     view ever stops blanking string content, that brace re-opens the walk, the config above
    #     comes back into scope, and the key drops to `info` -> DEAD. Without it the C1 regression
    #     was measured to pass the canary unnoticed.
    # ACCEPTED GAP: this shape does NOT cover `_MAPS_URL_KEY` widening (H1's own class), because a
    # token in a `?key=` URL never reaches the generic path. Covering that too would need a second
    # rule id; judged not worth it. See the design doc's canary section.
    # components/api_client.js: an OpenAI sk-proj- key literal in client JS (the HIGH rule).
    # components/firebase_config.js: a Firebase web apiKey in its config object (the ALLOWLIST rule,
    # `info`). Both directions are planted: this guard's two regressions were both a SILENT flip
    # between them, which a one-rule canary could not see (#488 gate, H6).
    canary_plant = CanaryPlant(
        files={
            "components/api_client.js": (
                'const OPENAI_KEY = "sk-proj-CANARYFAKE0123456789abcdefGHIJ";\n'
                "export function client() { return OPENAI_KEY; }\n"
            ),
            "components/firebase_config.js": (
                "export const firebaseConfig = {\n"
                '    apiKey: "AIzaSyCANARY0123456789abcdefGHIJKLMNOPQ",\n'
                '    authDomain: "canaryapp.firebaseapp.com",\n'
                '    projectId: "canaryapp",\n'
                "};\n"
            ),
            "components/gcp_server_key.js": (
                "export const firebaseConfig = {\n"
                '    apiKey: "AIzaSyCANARYWIDEN0123456789abcdefghijkl",\n'
                '    authDomain: "widencanary.firebaseapp.com",\n'
                "};\n"
                'const closeTpl = "}", apiKey = "AIzaSyCANARYSERVER0123456789abcdefghijk";\n'
                "export function geocode(q) { return fetch(GEOCODE_URL + q + apiKey); }\n"
            ),
            # A runtime config served to the browser with a secret-named literal. No provider
            # prefix on purpose, so only the runtime-config rule can see it.
            "public/runtime-config.js": (
                "window.__RUNTIME_CONFIG__ = {\n"
                '    API_URL: "/api",\n'
                '    JWT_SECRET: "canary-signing-secret-0123",\n'
                "};\n"
            ),
            # The whole environment written into a served script by the web container's entrypoint.
            "frontend-docker-entrypoint.sh": (
                "#!/bin/sh\n"
                "printenv | sed 's/=/: /' > /usr/share/nginx/html/env.js\n"
                "exec nginx -g 'daemon off;'\n"
            ),
            # A key that survives only in a committed build bundle: `dist/` is outside the walk, so
            # only the bounded bundle look can see it.
            "dist/assets/index-canary.js": (
                '(function(){var k="sk-ant-CANARYBUNDLE0123456789abcdefGHIJ";window.__k=k})();\n'
            ),
        },
        expects=frozenset({
            _RULE_BUNDLE_KEY,
            "client-side-secret-literal/hardcoded-api-key-literal",
            "client-side-secret-literal/public-browser-key",
            # The third direction: an AIza key the allowlist REFUSED. Only AIza tokens can produce this
            # rule, so a widened allowlist stops it firing and the canary reports DEAD — which the two
            # rules above cannot detect, because the non-Google plant keeps the generic HIGH rule alive
            # however far the allowlist widens (#488 re-gate, F3).
            "client-side-secret-literal/google-key-not-public",
            _RULE_RUNTIME_KEY,
            _RULE_ENV_DUMP,
        }),
    )

    # The HIGH finding's remediation, in two wordings (#1082). The client text is the original and
    # stays byte-for-byte for every profile that fired before #1082. The neutral one is for a repo
    # reached only through `typescript`, where "proxy it through a backend" is advice a backend file
    # cannot take. Neither field is fingerprinted; only the message head is.
    _CLIENT_REMEDIATION = (
        "Never place a secret in client code. Proxy the third-party call through "
        "a backend that holds the key server-side (a Supabase Edge Function, a "
        "FastAPI route) and store the value in a secret manager / server env — the "
        "client calls your endpoint, never the third party directly. Rotate the "
        "exposed key immediately. Suppress with `// security: allow-client-side-secret` "
        "only for a confirmed non-secret / fixture value."
    )
    _NEUTRAL_REMEDIATION = (
        "Read the key at runtime from a secret manager or a server environment variable instead of "
        "a source literal. Rotate the exposed key immediately and purge it from git history, since "
        "removing the line does not remove it from past commits, forks or build artifacts. If this "
        "file is bundled into a browser app, also proxy the third-party call through a backend so "
        "the key never reaches the client. Suppress with `// security: allow-client-side-secret` "
        "only for a confirmed non-secret / fixture value."
    )
    _NEUTRAL_TITLE = "Hardcoded provider API-key / secret literal in JavaScript/TypeScript source"

    def applies(self, profile: StackProfile) -> bool:
        # The gate must accept every feature `_JS_SUFFIXES` can produce. `detect.py` sets
        # `javascript` only for `.js/.jsx` and `typescript` for `.ts/.tsx`, so without `typescript`
        # a TS-only repo was never scanned, and whether a TS backend's key gated depended on an
        # unrelated `.js` file existing (#1082).
        return bool({"frontend", "javascript", "typescript"} & profile.features)

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        # Which side the HIGH finding's wording assumes (#1082). A repo reached only through
        # `typescript` is usually a backend, so its title, message and remediation must not
        # claim a client bundle; every profile that fired before #1082 keeps the client text.
        client = "frontend" in profile.features or "javascript" in profile.features
        for f in iter_files(root, _JS_SUFFIXES):
            # A genuine test/fixture/example path is DOWNGRADED, not dropped: most keys
            # under `tests/`/`fixtures/`/`examples/` really are deliberately fake, but "usually" is
            # not "always" — a real key pasted into a fixture during debugging is a live leak, and
            # dropping the finding entirely means the report cannot distinguish that case from "no
            # key in this file at all". `nonprod` lowers severity in the per-match loop below
            # instead of skipping the file outright (mirrors the public-browser-key allowlist's own
            # "downgrade, not suppress" contract in this same guard, #488 B3).
            nonprod = is_nonproduct_path(rel(root, f), profile.archive_segments)
            text = read(f)
            if pragma_present(_PRAGMA, text, dialect="js"):
                continue
            # Blank comments so a documented example key in a `//`/`/* */` note never fires.
            stripped = strip_js_comments(text)
            code_lines = stripped.splitlines()
            # The STRUCTURE view: comments AND string contents blanked, offsets preserved. Computed
            # ONCE per file, not once per match — the previous per-match mask made the scan
            # super-linear (400 matches 0.14s -> 0.71s, 2000 matches 0.69s -> 16s; re-gate M1).
            struct = strip_js_comments(text, strip_strings=True)
            line_starts = [0]
            for ln in code_lines:
                line_starts.append(line_starts[-1] + len(ln) + 1)
            for lineno, line in enumerate(code_lines, 1):
                # finditer, not search: a multi-provider config object on one line (a very plausible
                # vibe-coded shape) carries more than one secret; naming the provider keeps each finding
                # distinct despite the shared line-level location.
                for m in _PROVIDER_KEY.finditer(line):
                    # A Firebase web `apiKey` / Maps browser key is a PUBLIC project identifier
                    # that Google requires in client code — reporting it HIGH with "rotate
                    # immediately" is an unfixable CI finding (#488 review).
                    pos = line_starts[lineno - 1] + m.start()
                    scope = _enclosing_expression(struct, stripped, pos)
                    if _is_public_browser_key(m.group(0), code_lines, lineno - 1, m.start(), scope):
                        # DOWNGRADE, not suppress (#488 second-pass review, B3). Dropping the finding
                        # entirely meant the report could not distinguish "no Google key here" from
                        # "a Google key we decided was fine", and the allowlist is a judgment the
                        # reader should be able to audit. `info` is below the default `--fail-on
                        # high` gate, so it still cannot produce an unfixable CI failure.
                        out.append(self._public_key_finding(root, f, lineno, m.start() + 1))
                        continue
                    provider = _provider_label(m.group(0))
                    # A Google `AIza…` key that FAILED the allowlist gets its own rule id, not the
                    # generic one. This is what makes the canary able to see the allowlist WIDENING
                    # (#488 re-gate, F3): `canary.compare()` asks whether each expected rule fires
                    # ANYWHERE, so while every high finding shared `hardcoded-api-key-literal`, the
                    # non-Google `sk-proj-` plant kept that rule alive no matter how far the AIza
                    # allowlist widened — a guard that started downgrading every Google key still
                    # read as alive. With a rule only AIza keys can produce, widening silences it and
                    # `doctor --canary` reports DEAD. Measured, not assumed: the plant alone did not
                    # work, this does.
                    rule = (
                        "client-side-secret-literal/google-key-not-public"
                        if m.group(0).startswith("AIza")
                        else "client-side-secret-literal/hardcoded-api-key-literal"
                    )
                    # DOWNGRADE, not drop, for a genuine test/fixture path — same
                    # SHAPE as the public-browser-key allowlist above (a downgrade, not a drop),
                    # but a different target severity: `medium`, not `info`. This is a key that
                    # LOOKS real and failed the public-key allowlist, just possibly-fake by path
                    # convention — not a confirmed-public identifier — so it stays gateable by a
                    # repo that opts into `--fail-on medium` (one of the three choices the action's
                    # `fail-on` input accepts, `action.yml`; `low` is not, so a `low` downgrade would
                    # have been un-gateable through the action at any setting — decided explicitly
                    # on PR #583's review, not left as a default). Still sits below the default
                    # `--fail-on high`, so it cannot produce an unfixable CI failure out of the box.
                    severity: Severity = "medium" if nonprod else "high"
                    message = self._message(provider, client)
                    if nonprod:
                        message += (
                            " This file is under a test/fixture/example path, where keys are "
                            "usually deliberately fake — but this one still matches a real "
                            "provider key shape, so it is disclosed at reduced severity rather "
                            "than dropped silently."
                        )
                    out.append(
                        Finding(
                            check_id=self.id,
                            severity=severity,
                            title=self.title if client else self._NEUTRAL_TITLE,
                            # Column is part of the location so two keys of the SAME provider on one
                            # line produce distinct fingerprints. Varying only the provider label left
                            # them byte-identical, and `exceptions.py` matches on fingerprint, so
                            # waiving one (say, after rotating the stale half of a primary/fallback
                            # pair) silently waived the other, still-live secret (#488 gate, B35).
                            location=f"{rel(root, f)}:{lineno}:{m.start() + 1}",
                            message=message,
                            remediation=self._CLIENT_REMEDIATION if client else self._NEUTRAL_REMEDIATION,
                            rule=rule,
                            standards=list(_STANDARDS),
                        )
                    )
        out.extend(self._bundle_findings(root, profile))
        out.extend(self._runtime_config_findings(root, profile))
        out.extend(self._env_dump_findings(root, profile))
        return out

    def _bundle_findings(self, root: Path, profile: StackProfile) -> list[Finding]:
        """Provider-prefix literals inside a committed `dist/` or `build/` bundle.

        Google `AIza` keys are skipped: in a bundle a Firebase web key or a Maps browser key is public by
        design and the source rule's context check cannot be run on minified code. A match that contains
        `EXAMPLE` (the documented AWS sample key, which many SDK bundles carry) is skipped too."""
        out: list[Finding] = []
        build_dirs, dirs_capped = _find_build_dirs(root)
        cut_short: list[tuple[str, str]] = []
        for bdir in build_dirs:
            if is_gitignored(root, bdir, is_dir=True):
                continue
            files, files_capped, unlisted = _bundle_scripts(bdir)
            folder_hits = 0
            # Why the look at this folder stopped short, in the order met (a dict as an ordered set).
            cut_reasons: dict[str, None] = {}
            if files_capped:
                cut_reasons["more files than the per-folder cap"] = None
            if unlisted:
                cut_reasons["a folder that could not be listed"] = None
            for f in files:
                if _BUNDLE_CUT_FINDINGS in cut_reasons:
                    break  # the cap is full and disclosed: no later file can add a finding
                try:
                    data, more = read_bytes_prefix(f, _BUNDLE_MAX_BYTES)
                except OSError:
                    # One unreadable build file must not cost the guard its other findings.
                    cut_reasons["a file that could not be read"] = None
                    continue
                if more:
                    cut_reasons["a file larger than 2 MiB"] = None
                text = data.decode("utf-8", errors="ignore")
                seen_labels: set[str] = set()
                # Both asked at most once per file and only once a key is in hand. The pragma check
                # strips the file's comments (about 0.1s per bundle), and `is_gitignored` re-reads the
                # `.gitignore` files on the way down: asking for every file of a large build folder took
                # 30s on a 600-file one. A pragma still applies to every file that could report.
                ignored: bool | None = None
                pragma: bool | None = None
                for m in _PROVIDER_KEY.finditer(text):
                    token = m.group(0)
                    if token.startswith("AIza") or "EXAMPLE" in token:
                        continue
                    label = _provider_label(token)
                    if label in seen_labels:
                        continue
                    # Before the two questions below: past the cap they cost a comment strip per file
                    # and could change nothing but the disclosure.
                    if folder_hits >= _BUNDLE_MAX_FINDINGS:
                        cut_reasons[_BUNDLE_CUT_FINDINGS] = None
                        break
                    if ignored is None:
                        ignored = is_gitignored(root, f)
                    if pragma is None:
                        pragma = pragma_present(_PRAGMA, text, dialect="js")
                    if ignored or pragma:
                        break
                    seen_labels.add(label)
                    folder_hits += 1
                    line = text.count("\n", 0, m.start()) + 1
                    col = m.start() - (text.rfind("\n", 0, m.start()) + 1) + 1
                    nonprod = is_nonproduct_path(rel(root, f), profile.archive_segments)
                    out.append(Finding(
                        check_id=self.id,
                        severity="medium" if nonprod else "high",
                        title="Provider API key committed inside a build bundle",
                        location=f"{rel(root, f)}:{line}:{col}",
                        message=(
                            f"A {label} key literal sits inside the committed build output "
                            f"`{rel(root, f)}`. Whatever serves this folder ships the key to every visitor, "
                            "and it is in git history. The bundle is generated, so cleaning the source "
                            "does not remove it."
                            + (" This file is under a test/fixture/example path, so it is disclosed "
                               "at reduced severity." if nonprod else "")
                        ),
                        remediation=(
                            "Rotate the key now. Add the build folder to .gitignore and remove it from "
                            "version control (`git rm -r --cached`), purge the key from history, and "
                            "rebuild with the third-party call proxied through a backend that holds the "
                            "key server-side. Suppress with `// security: allow-client-side-secret` in the "
                            "bundle only for a confirmed non-secret value."
                        ),
                        rule=_RULE_BUNDLE_KEY,
                        standards=list(_STANDARDS),
                    ))
            if cut_reasons:
                cut_short.append((rel(root, bdir), ", ".join(cut_reasons)))
        if dirs_capped or cut_short:
            names = "; ".join(f"`{d}` ({why})" for d, why in cut_short)
            out.append(Finding(
                check_id=self.id,
                severity="info",
                title="Committed build-output key scan was cut short",
                location=cut_short[0][0] if cut_short and not dirs_capped else ".",
                message=(
                    "The look inside `dist/` and `build/` folders for provider keys hit its limits"
                    + (" (the search for build folders stopped early)" if dirs_capped else "")
                    + (f"; not read in full: {names}" if cut_short else "")
                    + ". Nothing is reported for the part that was not read, which is not the same as "
                    "no key being there."
                ),
                remediation=(
                    "Check the build folders by hand (`git ls-files dist build | xargs grep -lE "
                    "'sk-(proj|ant)-|AKIA'`) and make sure `dist/` and `build/` are in .gitignore."
                ),
                rule=_RULE_BUNDLE_TRUNCATED,
                standards=list(_STANDARDS),
            ))
        return out

    def _runtime_config_findings(self, root: Path, profile: StackProfile) -> list[Finding]:
        """Secret-named keys in a config object served to the browser: a window-global object literal
        in any JS file or inline `<script>`, or the top-level object of a named config script under a
        served folder (`public/env.js`), templates (`env.js.template`) included."""
        out: list[Finding] = []
        js = list(iter_files(root, _JS_SUFFIXES))
        templates = [f for f in iter_files(root, _TEMPLATE_SUFFIXES) if Path(f.stem).suffix == ".js"]
        html = list(iter_files(root, (".html", ".htm")))
        for f in sorted({*js, *templates, *html}):
            relp = rel(root, f)
            if is_nonproduct_path(relp, profile.archive_segments):
                continue
            text = read(f)
            is_html = f.suffix.lower() in (".html", ".htm")
            if is_html:
                # No HTML comment dialect exists, so this reads the raw text (an `<!-- -->` carries it).
                if pragma_present(_PRAGMA, text, dialect=comment_dialect_for(f)):
                    continue
                chunks = _inline_scripts(text)
            else:
                if pragma_present(_PRAGMA, text, dialect="js"):
                    continue
                chunks = [(0, text)]
            parts = {p.lower() for p in Path(relp).parts[:-1]}
            served = bool(parts & _SERVED_DIRS) and _SERVED_CONFIG_NAME.match(f.name) is not None
            starts: list[int] = []
            for base_off, chunk in chunks:
                for off, key, severity in _runtime_config_hits(chunk, served_config=served and not is_html):
                    pos = base_off + off
                    # A bisect into the line starts, built once per file: a per-hit `text.count`
                    # made a file of N hits cost O(N^2) (#1261 review, M2 follow-up).
                    starts = starts or _line_starts(text)
                    lineno = bisect_right(starts, pos)
                    col = pos - starts[lineno - 1] + 1
                    out.append(self._runtime_key_finding(relp, lineno, col, key, severity))
        return out

    def _runtime_key_finding(self, relp: str, lineno: int, col: int, key: str, severity: Severity) -> Finding:
        filled = severity == "medium"
        return Finding(
            check_id=self.id,
            severity=severity,
            title=(
                "Secret-named slot in a runtime config served to the browser"
                if filled else "Secret value in a runtime config served to the browser"
            ),
            location=f"{relp}:{lineno}:{col}",
            message=(
                f"`{key}` is a secret-named key in a config object the browser loads, so its value "
                "is served to every visitor. "
                + (
                    "The value here is a placeholder or a bundler env reference that a deploy step "
                    "or the bundler fills in, so the real secret ships once it is filled."
                    if filled else
                    "The value is a literal, so anyone who opens the page source or devtools reads it."
                )
            ),
            remediation=(
                "Keep only public settings (API base URLs, publishable keys, feature flags) in a "
                "runtime config. Move the secret to the server side and have the browser call your "
                "own endpoint, which holds it. Rotate the value if it was ever served. Suppress with "
                "`// security: allow-client-side-secret` only for a confirmed non-secret."
            ),
            rule=_RULE_RUNTIME_KEY,
            standards=list(_STANDARDS),
        )

    def _env_dump_findings(self, root: Path, profile: StackProfile) -> list[Finding]:
        """A Dockerfile or entrypoint script that writes the WHOLE environment into a served file."""
        out: list[Finding] = []
        files = {*iter_dockerfiles(root), *iter_files_named(root, *_SHELL_NAMES)}
        for f in sorted(files):
            relp = rel(root, f)
            if is_nonproduct_path(relp, profile.archive_segments):
                continue
            text = read(f)
            if pragma_present(_PRAGMA, text, dialect=comment_dialect_for(f)):
                continue
            for lineno, line in _logical_shell_lines(text):
                target = _env_dump_target(line)
                if target is None:
                    continue
                out.append(Finding(
                    check_id=self.id,
                    severity="medium",
                    title="Whole environment written into a file served to the browser",
                    location=f"{relp}:{lineno}",
                    message=(
                        f"This step writes every environment variable into `{target}`, a script or "
                        "config the web server hands to any visitor. Any secret the container holds "
                        "(a database password, a signing key, a provider key) is then public."
                    ),
                    remediation=(
                        "Write only the variables the front end needs: filter to the public prefix "
                        "(`printenv | grep '^VITE_'`), or name each one "
                        "(`envsubst '$API_URL' < env.js.template > env.js`). Keep secrets out of the "
                        "web container's environment. Suppress with `# security: allow-client-side-secret` "
                        "only if the container holds no secret."
                    ),
                    rule=_RULE_ENV_DUMP,
                    standards=list(_STANDARDS),
                ))
        return out

    @staticmethod
    def _message(provider: str, client: bool) -> str:
        """The HIGH finding's message, worded for the side the file is likely on.

        A repo reached only through `typescript` (#1082: no `frontend`, no `javascript`) is usually
        a TS backend, so "ships to every visitor" would be false there. Every profile that already
        fired before #1082 keeps the original text BYTE-FOR-BYTE: `Finding.fingerprint()` hashes
        `message[:120]`, so rewording it would orphan existing baselines and triage verdicts. That
        includes a `javascript`-only backend, whose message stays the client wording."""
        if client:
            return (
                f"A hardcoded {provider} API key / secret is in client-side JavaScript. "
                "Everything in the client bundle ships to every visitor, so the key is "
                "public the moment the app is served — anyone can read it in devtools "
                "and spend or pivot with it."
            )
        return (
            f"A hardcoded {provider} API key / secret is committed in JavaScript/TypeScript source. No "
            "frontend stack was detected, so this may be server code, but the key is still "
            "readable by anyone with access to the repository, its history, a fork or a build "
            "artifact, and they can spend or pivot with it."
        )

    def _public_key_finding(self, root: Path, f: Path, lineno: int, col: int) -> Finding:
        """The allowlisted Firebase/Maps browser key, disclosed at `info` rather than dropped.

        Google documents these as non-secret and REQUIRED in client code, so reporting one HIGH with
        "rotate immediately" is an unfixable CI finding. But dropping it silently means the report
        cannot distinguish "no Google key in this file" from "a Google key this guard decided was
        fine", and an allowlist is exactly the judgment a reader should be able to audit. `info` is
        below the default `--fail-on high` gate, so it discloses without gating (#488 review).

        The location carries the COLUMN for the same reason the HIGH path does (B35): the message is
        constant, so two allowlisted keys on one line were byte-identical in rule + location +
        message and shared one fingerprint — waiving one waived the other. That matters most here:
        given the allowlist is a judgment call, an `info` `public-browser-key` is exactly where a
        mis-allowlisted SERVER key would land, so its identity must be per-key (#488 gate, H5)."""
        return Finding(
            check_id=self.id,
            severity="info",
            title="Public Google browser key (Firebase/Maps) in client code",
            location=f"{rel(root, f)}:{lineno}:{col}",
            message=(
                "An `AIza…` key is bound to an api-key-named field inside Firebase / Google Maps "
                "client wiring, so it is treated as a PUBLIC project identifier rather than a "
                "secret. Google documents these as non-secret and required in client code. "
                "Disclosed rather than dropped so the allowlist decision is visible."
            ),
            remediation=(
                "No rotation needed if this really is a Firebase web `apiKey` or a Maps browser "
                "key. Confirm the protection that actually applies to them: API-key application "
                "restrictions (HTTP referrer / bundle id) plus per-API restrictions in the Google "
                "console, and Firebase Security Rules on every accessible resource. If this is a "
                "SERVER key that happens to sit in client wiring, treat it as a real leak and "
                "rotate it."
            ),
            rule="client-side-secret-literal/public-browser-key",
            standards=list(_STANDARDS),
        )


def _bundle_scripts(bdir: Path) -> tuple[list[Path], bool, bool]:
    """`.js`/`.mjs`/`.cjs` files under one build folder, sorted, plus whether the `_BUILD_MAX_FILES` file
    cap stopped the look and whether a folder in it (the build folder itself included) could not be
    listed. Both are disclosed, so a part that was never read does not pass for a clean one. Symlinks are
    never followed and `node_modules` is never entered."""
    found: list[Path] = []
    seen = 0
    unlisted = False
    stack = [bdir]
    while stack:
        directory = stack.pop()
        try:
            entries = sorted(directory.iterdir())
        except OSError:
            unlisted = True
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
                return sorted(found), True, unlisted
            if e.name.endswith(_BUNDLE_SUFFIXES):
                found.append(e)
    return sorted(found), False, unlisted
