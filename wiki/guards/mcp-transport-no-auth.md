---
type: Guard
title: "mcp-transport-no-auth"
description: "MCP server exposes an HTTP/SSE/Streamable-HTTP transport with no authentication."
timestamp: "2026-12-23T00:00:00Z"
guard_id: "mcp-transport-no-auth"
checklist_section: ["4"]
standards: ["OWASP:A01", "OWASP:A07", "OWASP-ASI:ASI04"]
---

# MCP server exposes an HTTP/SSE transport with no authentication

_Author — 2026-09-21_

---

## The threat

An MCP server started with an HTTP, SSE, or Streamable-HTTP transport is a network-reachable,
mutation-capable RPC surface — every tool the server exposes becomes callable by anyone who can
reach the port, unless the server itself enforces authentication. Nothing in the MCP protocol
requires this; the reference SDKs ship it opt-in, not on by default, and a stdio-transport server
(spawned locally, no network exposure by construction) needs no such check at all — so the same
code pattern that is completely safe over stdio becomes a fully open RPC endpoint the moment it is
switched to a network transport with no auth added alongside it.

WHO reaches this: anyone who can route a request to the listening port — the public internet if
bound to `0.0.0.0`, or any other process/container on a shared host even when "internal."
WHAT privilege: every capability the server's tools expose, backed by whatever credentials the
server process itself holds (database access, cloud API keys, file system, a payment vault).
TO WHAT EFFECT: unauthenticated remote tool invocation — read, write, or destructive operations,
depending on what the server's tools do. Standards: OWASP:A01 (Broken Access Control), OWASP:A07
(Identification and Authentication Failures), OWASP-ASI:ASI04 (Agentic Supply Chain
Vulnerabilities — an unauthenticated agent-tool endpoint is exactly this class's shape).

This is a real, current, and recurring vulnerability class, not a theoretical one. Three real CVEs
of this exact shape were found and verified during this project's own MCP-server research effort:
CVE-2026-59971 (`mysql_mcp_server`, CVSS 10 — no `security_settings` configured at all, binds
`0.0.0.0` by default, giving an unauthenticated caller direct `cursor.execute()` access), CVE-2026-
44895 (GitLab MCP Server — SSE transport with no authentication and a wildcard CORS policy,
exposing 86 tools), and CVE-2026-54618 (an unauthenticated `/mcp` endpoint on a tunnel deployment
reaching a full credential vault's read/write/search/move/delete operations).

## Why it's often introduced / Why this guard fits the stack

Most MCP servers start life as a local, stdio-launched tool — spawned by a client like Claude
Desktop as a subprocess, with no network exposure to think about at all. The failure mode is what
happens when that same server is later exposed remotely (a shared team deployment, a hosted
integration, a Docker container with a published port) without anyone separately adding
authentication, because the original code simply never needed it:

```python
# Started life as a local stdio tool -- worked fine, no auth needed (spawned as a subprocess).
app = Server("my-tools")
app.run(transport="stdio")

# Later: "let's make this a shared team server" -- transport swapped, auth never added.
app.run(transport="sse", host="0.0.0.0", port=8080)
```

The second version is a straightforward, easy-to-miss upgrade: the developer's mental model is
"same tools, just reachable over HTTP now," not "I am publishing an unauthenticated RPC endpoint
with database/filesystem/API access to the network." Nothing in the MCP SDK's API surface forces
the question — `.run(transport="sse", ...)` works identically whether or not auth is configured.

## Detection design

1. **`applies()` gate:** `"mcp" in profile.features`, plus any of python/javascript/typescript;
   or `"mcp-go"` / `"mcp-rust"` in profile.features on its own (the Go and Rust branches, sections below).
   Originally Python-only (the official Python SDK / FastMCP idiom); (sentrymcp's
   `MCPA-AUTH-NOAUTH-JS-001`, fetched and read in full) widened this to also cover JS/TS source
   (see Known bypasses for the still-uncovered config/Dockerfile-launched variant of this class).
2. **Files scanned (Python):** `python_scan_dirs(root, profile)` + `iter_files(d, (".py",))`,
   `is_nonproduct_path` filtered — the same plain-text Python source scan several sibling MCP
   guards use. No AST. The shared walker skips `.venv`/`site-packages`/`node_modules` and nested
   worktrees; a bare `rglob` here once read every vendored file and reported a vendored MCP server
   as this repo's (#1042).
   **Files scanned (JS/TS):** `iter_files(root, (".js", ".jsx", ".ts", ".tsx"))`,
   `is_nonproduct_path` filtered — same plain-text scan, different extension set.
3. **Patterns, Python (all three must hold in the same file):**
   - `_HTTP_TRANSPORT` — an HTTP/SSE/Streamable-HTTP transport setup signal:
     `SSEServerTransport`, `StreamableHTTPServerTransport`, `sse_app(`, or
     `.run(...transport="sse"|"streamable-http"|"http"...)`. The `.run(` body between the paren
     and `transport=` is a bounded `[^)]{0,2000}`. The bound keeps the scan linear on untrusted
     input: an unbounded `[^)]*` is O(n^2) on a file of unterminated `.run(` runs. The `[^)]`
     class stops the match at the call's own `)`, so a `transport=` after the call never counts.
   - `_LOOPBACK_HOST` — its ABSENCE is required to fire: an explicit `host="127.0.0.1"` /
     `"localhost"` / `"::1"` exempts the file. An explicit non-loopback bind, an unset host, or a
     host read from config/env are all treated the same (fire) — the SDKs' own default bind is
     not loopback-only either, so "no explicit host" is not a safe default to assume.
   - `_AUTH_MARKER` — its ABSENCE anywhere in the file is required to fire: `Authorization`,
     `Bearer`, the SDK's own `AuthSettings`/`TokenVerifier`/`auth_provider`, FastAPI-style
     `Depends(`/`Security(` injection some servers wrap the transport in, `api_key`/`apiKey`,
     `oauth`, `require_auth`, plus the JS/TS-idiomatic camelCase spellings
     `verifyToken(`/`checkAuth(`/`requireAuth`/`authenticate(`/`X-API-Key` (shared across both
     the Python and JS/TS scan paths — `requireAuth` has no underscore, so it never matched the
     pre-existing `require_auth\b`). Deliberately broad — favors signal over precision the same
     way `mcp-tool-unverified`'s own trust-marker check does.
4. **Patterns, JS/TS (all three must hold in the same file):**
   - A transport call. `_JS_HTTP_TRANSPORT_MCP_SPECIFIC` (`new SSEServerTransport(`) counts on
     its own. `_JS_HTTP_TRANSPORT_GENERIC` (`app.listen(` or `createServer(`) counts only when
     `_JS_MCP_SIGNAL` also matches in the SAME file: an import from
     `@modelcontextprotocol/sdk/server/...`, `StreamableHTTPServerTransport`,
     `SSEServerTransport`, or `new McpServer(`. So a plain Express API elsewhere in an MCP repo
     does not fire (H1 of the #1058 review), and neither does a file whose only MCP mention is a
     comment, a bare `McpServer` string label, or an MCP **client** import (round-2 M2). The
     transport call and the MCP signal are both read from `strip_js_comments` output, so a
     commented-out `app.listen(` does not count either. Strings are not blanked for the MCP
     signal, so a string that quotes the server import path still counts; the transport call
     itself must be live code on the anchor mask (#1055). The two silencers below read live code
     too, not the raw text (#1055).
   - `_JS_LOOPBACK_HOST` — its ABSENCE is required to fire: an explicit
     `.listen(port, "127.0.0.1"|"localhost"|"::1")` in live code exempts the file.
   - `_AUTH_MARKER`: the same shared marker set as the Python path (above), credited when the
     match is live code or sits in a string literal that is one whitespace-free token (a header
     name, an env key, a package name or module path).
5. **Inline opt-out pragma:** `# security: allow-mcp-transport-no-auth` (Python) /
   `// security: allow-mcp-transport-no-auth` (JS/TS), checked once per file through
   `pragma_present` (`dialect="python"` / `dialect="js"`), so it counts only as a comment: a
   string that quotes it does not suppress (H2 of the #1058 review).
6. **Severity/standards:** `critical`, `["OWASP:A01", "OWASP:A07", "OWASP-ASI:ASI04"]`. Rule ids:
   `mcp-transport-no-auth/http-transport-unauthenticated` (Python),
   `mcp-transport-no-auth/js-http-transport-unauthenticated` (JS/TS),
   `mcp-transport-no-auth/go-http-transport-unauthenticated` (Go),
   `mcp-transport-no-auth/rust-http-transport-unauthenticated` (Rust).

## Go

`detect.py` turns on a separate `mcp-go` feature when an owned `go.mod` directly requires
`github.com/mark3labs/mcp-go` or `github.com/modelcontextprotocol/go-sdk` (a `// indirect`
requirement, a `replace` directive, a comment, or a module listed in an `exclude`, `replace` or
`retract` block does not count: only a `require` block's bare lines are requirements). It is not `mcp`: that feature
selects about thirty guards that read only Python or JS/TS, and turning it on for a Go-only repo
would list them as run with nothing read. On the 22-repo calibration sample (12 Go, 10 Rust MCP
servers), `mcp-go` was the only feature that changed, on 11 of the 12 Go repos (the go-sdk's own
repo declares the module and stays off), and no feature was removed anywhere.

The Go rule fires CRITICAL when all three hold:

1. A product `.go` file (not `_test.go`, not an examples/test path) calls an SDK network
   transport: mcp-go's `NewStreamableHTTPServer(`/`NewSSEServer(`, or the go-sdk's
   `NewStreamableHTTPHandler(`/`NewSSEHandler(`. Read from `strip_go_comments(text,
   strings="all")`, so a constructor named in a comment or only inside a string (help text, or an
   error message that quotes `server.NewSSEServer(s)`) is not a call, and a `func NewSSEServer(`
   definition (the SDK's own source) is not one either.
2. No loopback listen address (`"127.0.0.1:N"`, `"localhost:N"`, `"[::1]:N"`) in that file, or
   in any Go file on an `mcp` path (`cmd/app/mcp/mcp.go`), where a CLI keeps the listen flag
   apart from the server, and no loopback default handed to a bind setting anywhere in the Go code
   (`flag.String("host", "127.0.0.1", ...)`, a `listen-addr`/`bind_address` default). A loopback
   address of another service (`"localhost:5432"` for a database, a `redis-url` default) does not
   count.
3. No non-test Go file in the repo checks an inbound credential: the go-sdk's
   `RequireBearerToken` or an app's own `RequireBearer(`/`RequireAuth(` wrapper, an app error
   helper handed the response writer and a 401 (`writeError(w, http.StatusUnauthorized, ...)`),
   a credential header read off the request (`r.Header.Get("Authorization")`,
   gin's `c.GetHeader(...)`, `X-API-Key`), a 401 answered through a response writer or a framework
   abort, or a `WWW-Authenticate` header set. Matched with comments and raw (backtick) string
   content blanked (`strip_go_comments(text, strings="raw")`), so an embedded README, usage text
   or template that spells a check earns no credit. Interpreted strings are kept, because the
   header read needs its `"Authorization"` argument.

The auth credit is repo-wide because Go servers keep auth middleware in its own package and
wire it up in `main.go`. It is inbound-only because the shared `_AUTH_MARKER` words credited every
repo in the sample: each Go MCP server also calls an API (Slack, an LLM provider, GitHub) with a
key or a Bearer header, which is the server authenticating to someone else. Rule 4 holds: every
Go file is read for the credit, non-product paths included; `_test.go` is not, as test code that
sends a header is not a server checking one. Pragma: `// security: allow-mcp-transport-no-auth`
(`dialect="go"`, a comment only).

**Real-world check (2026-12-08).** 96 Go repos where `mcp-go` turned on: the 11 Go repos of the
22-repo sample, plus 85 from a GitHub code search for the go-sdk/mcp-go rebinding opt-out. 5
findings, 4 real and 1 false positive:

| Repo | Verdict |
|---|---|
| glidea/zenfeed | real: SSE on its default `:1301`, no inbound auth, config-editing tools |
| petaki/satellite | real: empty default address (every interface), no auth, destructive probe tools; an `allowedHosts` middleware guards rebinding but is not auth |
| TechXploreLabs/seristack | real: its identity middleware only copies headers into the context |
| palemoky/chinese-poetry-api | real shape, low impact: unauthenticated, read-only public data |
| LumeWeb/mcpplane | false positive: a library helper (`sdk/httphandler.go`) that builds a handler for callers to mount |

Silent and correct across the rest, e.g. github-mcp-server, nginx-ui, whodb, radar, MCPJungle,
weaviate and logchef check a token; slackdump and GoogleCloudPlatform/khi default to loopback. Three
calibration changes came from these runs: inbound-only credit (the shared auth words credited all
11 first-sample repos through their outbound API keys), the loopback credit on an `mcp` path
(slackdump) and on a bind-setting default anywhere (khi), and an app's own `RequireBearer(` wrapper
or 401 error helper (family-tab).

## Rust

`detect.py` turns on an `mcp-rust` feature when an owned `Cargo.toml` declares a normal dependency on
`rmcp`, the official Rust MCP SDK: a `rmcp` key (or `rmcp.workspace = true`, or a renamed key whose
`package = "rmcp"`) in `[dependencies]`, `[workspace.dependencies]` or a `[target.<cfg>.dependencies]`
table, or a `[dependencies.rmcp]` table. `[dev-dependencies]` and `[build-dependencies]` do not count,
nor does the crate's own `[package] name = "rmcp"`, a longer crate name (`rmcp-macros`) or a vendored
manifest. Like `mcp-go`, it never turns on `mcp`, and it needs Rust source in the repo.

The Rust rule fires CRITICAL when all three hold:

1. A product `.rs` file starts an rmcp network transport in live code: `StreamableHttpService::new(`
   (a turbofish with one level of nested generics counts), `SseServer::serve(`,
   `SseServer::serve_with_config(` or `SseServer::new(` (the documented SSE entry, which hands back
   a router the app mounts itself). Comments and string content are blanked first
   (`strip_rust_comments(..., strings="all")`), so a doc comment or a log line naming the constructor
   is not a transport.
2. That file has no loopback listen address: `"127.0.0.1:8000"`, `"localhost:8000"`, `"[::1]:8000"`,
   a `format!("127.0.0.1:{}", port)` template, a bare `"127.0.0.1"` for a `(host, port)` pair,
   `Ipv4Addr::LOCALHOST` / `Ipv6Addr::LOCALHOST`, or `[127, 0, 0, 1]`. A loopback address in any
   Rust file on an `mcp` path also counts (a CLI keeps its default host there).
3. No non-test Rust file in the repo checks an inbound credential: reading the header off a request
   (`.get(header::AUTHORIZATION)` under any module path but `reqwest::`, `.get(&AUTHORIZATION)`,
   `.get("authorization")`, `.get("x-api-key")`), tower-http's `ValidateRequestHeaderLayer` /
   `RequireAuthorizationLayer` / `AsyncRequireAuthorizationLayer`, an axum
   `TypedHeader<Authorization<Bearer>>` extractor (turbofish too), or a 401 the server answers with. The 401 is the
   one marker an HTTP client also spells, so it does not count from `reqwest::StatusCode`, in a
   `==`/`!=` comparison or as a match-arm pattern (`StatusCode::UNAUTHORIZED =>`, `... | ...`).
   `.contains_key(AUTHORIZATION)` and a `headers["authorization"]` index do not count either: a client
   spells both (a presence check before inserting its own credential, a response or JSON map read),
   and a server that rejects a missing header answers 401, which counts on its own.

Cargo's own `tests/`, `benches/` and `examples/` targets and `*_test.rs` / `tests.rs` modules are not
read for the credit. Pragma: `// security: allow-mcp-transport-no-auth` (`dialect="rust"`, a comment
only; a pragma inside a string does not count).

**Real-world check (2026-12-23).** 24 public Rust repos that call `StreamableHttpService::new` in
non-example code (a GitHub code search), all of which turn on `mcp-rust`. 10 findings in 9 repos, 9
real by shape and 1 false positive that was fixed before this landed:

| Repo | Verdict |
|---|---|
| cachix/devenv | real: HTTP mode binds `0.0.0.0:{port}`, no inbound auth |
| lee-to/hlv | real: SSE mode binds `0.0.0.0`, no auth |
| arriqaaq/ilm | real shape, low impact: the MCP router is mounted on a public `0.0.0.0` web app serving read-only data |
| pauloremoli/logana | real: binds `[0, 0, 0, 0]` |
| sxhxliang/arp | real: binds `0.0.0.0:{port}` |
| Muvon/octocode, suatkocar/codegraph | real: HTTP mode on a user-given address (the docs' example is `0.0.0.0`), no auth |
| eva-ics/eva4 | real by shape: the listen address comes from config, and the code says it keeps a "trusted-network transport policy" with host checks off |
| kuochenfu/ai-hil-mcp | real by shape: the address comes from an env var (its doc example is loopback), no auth |
| ronanyeah/elm-mcp | false positive, fixed: binds `format!("127.0.0.1:{}", port)`, now read as loopback |

Silent and correct across the rest, e.g. greenbone openvas-mcp, trustify-mcp, markdownfs, sven,
chroma and deadlock-api check a credential; dbcooper, julie, magpie, goose and open-ontologies bind
loopback; tfmcp keeps its `"127.0.0.1"` default in `src/mcp/transport.rs`. One calibration change came
from these runs besides the `format!` template: the 401 credit skips `reqwest::` and match-arm
patterns, after `reqwest::StatusCode::UNAUTHORIZED | FORBIDDEN =>` in an API client credited a repo.

## When NOT to flag

- **stdio-only servers.** No network exposure by construction — the guard's `_HTTP_TRANSPORT`
  pattern never matches a file that only calls `.run(transport="stdio")` (or omits `transport=`
  entirely, since stdio is the SDK's own default).
- **An explicit loopback bind** (`host="127.0.0.1"`/`"localhost"`/`"::1"`) — not reachable from
  another host, exempted regardless of whether auth is present.
- **Any real auth marker present anywhere in the file** (in JS/TS: live code or a one-token
  string literal, never a comment or a sentence; the Python path still reads raw text). Even
  with a bind-all host, the guard
  treats the presence of `Authorization`/`Bearer`/`AuthSettings`/etc. as evidence *some*
  authentication mechanism is wired, rather than trying to prove it is wired to every route.

Use the pragma (`# security: allow-mcp-transport-no-auth` in Python,
`// security: allow-mcp-transport-no-auth` in JS/TS) for an audited, intentional case (e.g. a
server that is deliberately open by design, behind a separately-managed network-layer gate this
guard cannot see — a reverse proxy enforcing auth, a private VPC with no other tenants).

## Tests

| Test | What it checks |
|---|---|
| `test_flags_sse_transport_with_no_auth_marker` | SSE transport, bind-all, no auth marker — fires |
| `test_flags_streamable_http_transport_with_unset_host` | Streamable-HTTP transport, no explicit host at all — still fires (mirrors the real CVE-2026-59971 shape) |
| `test_stdio_only_server_does_not_fire` | FP-bait: stdio transport only — no network exposure |
| `test_explicit_loopback_bind_does_not_fire` | FP-bait: explicit `host="127.0.0.1"` |
| `test_auth_provider_present_does_not_fire` | FP-bait: `TokenVerifier` import present, even with bind-all |
| `test_bearer_token_check_marker_does_not_fire` | FP-bait: an `Authorization`/`Bearer` check elsewhere in the file |
| `test_non_mcp_http_server_does_not_fire` | FP-bait: a plain unrelated Python HTTP server, no MCP transport signal |
| `test_pragma_suppresses_finding` | the inline pragma silences the finding |
| `test_applies_requires_mcp_and_python_features` | `applies()` gate — `mcp` required, plus any of python/javascript/typescript |
| `test_js_flags_app_listen_with_no_auth_marker` | JS: `app.listen(8080, '0.0.0.0')`, no auth marker — fires |
| `test_ts_flags_sse_server_transport_with_no_auth_marker` | TS: `new SSEServerTransport(...)`, no auth marker — fires |
| `test_js_silent_with_loopback_bind` | FP-bait: `.listen(8080, 'localhost')` exempt |
| `test_js_silent_with_camelcase_auth_marker` | FP-bait: `requireAuth` (camelCase, not in the pre-existing marker list) silences the finding |
| `test_js_silent_on_unrelated_listen_call` | FP-bait: an event-bus `.listen(` in a stdio MCP server file is not a network transport |
| `test_js_silent_on_generic_listen_with_no_mcp_signal_in_file` | FP-bait: a plain Express `app.listen(` with no MCP signal in the file stays silent (H1) |
| `test_js_cross_file_auth_in_sibling_file_still_silences` | multi-file: an Express API with auth from a third file stays silent, the real MCP server file still fires (H1) |
| `test_js_silent_with_loopback_bind_behind_nested_call` | FP-bait: `.listen(Number(process.env.PORT), '127.0.0.1')` is exempt (H1) |
| `test_js_pragma_suppresses_finding` | the `//` pragma silences a JS finding (H2) |
| `test_js_pragma_in_string_does_not_suppress` | a string quoting the pragma does not suppress (H2) |
| `test_js_silent_when_the_mcp_signal_is_not_a_server` | FP-bait: an MCP mention in a comment, a string, or an SDK client import does not make an Express listener fire (round-2 M2) |
| `test_js_silent_when_the_only_listen_call_is_commented_out` | FP-bait: a commented-out `app.listen(` in a stdio MCP server stays silent (round-2 M2) |
| `test_js_still_fires_on_a_real_mcp_server_listener` | a server-subpath import, a low-level `Server` import, or a wrapped `new McpServer(` with a public listener still fires (round-2 M2) |
| `test_unrelated_security_helper_no_longer_masks_finding` | an unrelated `configure_security(` helper is not an auth marker (`\b`-anchored `Depends(`/`Security(`), so the guard still fires |
| `test_real_fastapi_security_dependency_still_silences` | FP-bait: a real `Depends(get_current_user)` / `Security(oauth2_scheme)` still silences |
| `test_multiline_run_transport_anchors_to_the_run_line` | a multi-line `.run(` finding points at the `.run(` line, not line 1 |
| `test_kwarg_heavy_run_with_transport_past_300_chars_still_fires` | a kwarg-heavy `.run(` whose `transport=` sits more than 300 chars in still fires |
| `test_closed_run_then_unrelated_transport_literal_does_not_fire` | FP-bait: a closed stdio `.run()` followed by an unrelated `transport='sse'` stays silent |
| `test_http_transport_regex_is_not_superlinear` | (slow) 128k unterminated `.run(` runs scan in linear time |
| `test_many_transport_signals_stay_linear` | (slow) a file of many transport signals scans in linear time (asserts the growth class) |
| `test_applies_on_mcp_go_alone` | Go: `mcp-go` alone selects the guard; `go` alone does not |
| `test_go_flags_http_transport_with_no_auth` | Go: mcp-go and go-sdk HTTP transports on `:8080`, no inbound auth, fire at the constructor line |
| `test_go_flags_sse_server` | Go: mcp-go's `NewSSEServer(` fires |
| `test_go_auth_in_another_package_credits` | multi-file: an Authorization check in `internal/middleware` silences the server in `main.go` |
| `test_go_sdk_require_bearer_token_credits` | FP-bait: the go-sdk's `auth.RequireBearerToken` wrapper |
| `test_go_loopback_listen_address_exempts` | FP-bait: `127.0.0.1:`, `localhost:`, `[::1]:` listen addresses |
| `test_go_auth_word_only_in_a_comment_does_not_credit` | a comment naming the missing auth does not credit |
| `test_go_auth_only_in_a_test_file_does_not_credit` | a `_test.go` client sending a Bearer header does not credit |
| `test_go_transport_only_in_a_comment_is_silent` | FP-bait: a commented-out constructor |
| `test_go_stdio_server_is_silent` | FP-bait: `ServeStdio` only |
| `test_go_examples_dir_does_not_anchor` | FP-bait: a server under `examples/` |
| `test_go_pragma_suppresses` / `test_go_pragma_in_a_string_does_not_suppress` | the `//` pragma works as a comment only |
| `test_go_rule_needs_the_mcp_go_feature` | a Python MCP repo with stray Go code is not read as a Go server |
| `test_go_outbound_api_credentials_do_not_credit` | an outbound client setting a Bearer header and comparing a 401 does not credit (the calibration finding) |
| `test_go_inbound_auth_check_credits` | FP-bait: gin `GetHeader` + 401 abort, `Header.Get("X-API-Key")` + `http.Error`, a `WWW-Authenticate` challenge, `WriteHeader(401)` |
| `test_go_loopback_flag_default_on_an_mcp_path_exempts` | multi-file: the listen flag default in `cmd/app/mcp/mcp.go` (slackdump's shape) |
| `test_go_loopback_address_of_another_service_does_not_exempt` | a `"localhost:5432"` database default elsewhere does not silence |
| `test_go_sdk_constructor_definition_is_not_a_transport` | FP-bait: the SDK's own `func NewSSEServer(` |
| `test_go_app_own_auth_helpers_credit` | FP-bait: `writeError(w, http.StatusUnauthorized, ...)`, `Auth.RequireBearer(...)`, `RequireAuth(h)` (family-tab's shape) |
| `test_go_401_compared_by_a_client_still_does_not_credit` | a helper comparing a client's 401 (no response writer first) does not credit |
| `test_go_loopback_bind_default_anywhere_exempts` | multi-file: a `host`/`listen-addr`/`bind_address` flag defaulting to loopback in another package (khi's shape) |
| `test_go_non_bind_or_public_default_does_not_exempt` | a database or redis loopback default, or a `0.0.0.0` host default, does not exempt |
| `test_go_transport_named_only_in_a_string_is_silent` | FP-bait: a constructor named only in an interpreted or raw string (a log line, help text) is not a transport (#1264 review M1) |
| `test_go_real_transport_on_a_line_with_a_string_still_fires` / `test_go_real_transport_after_a_string_mention_still_fires` | the string blanking does not hide a live call that shares a line with a string, or follows a string mention, and the finding anchors on the call's line |
| `test_go_auth_text_in_a_raw_string_does_not_credit` | an auth check spelled inside a raw-string document does not credit (#1264 review M2) |
| `test_go_real_header_read_beside_a_raw_string_still_credits` / `test_go_401_with_a_raw_string_message_still_credits` | FP-bait: a real header read, and a 401 answered with a raw-string message, still credit |
| `test_applies_on_mcp_rust_alone` / `test_rust_rule_needs_the_mcp_rust_feature` | Rust: `mcp-rust` alone selects the guard; Rust code in a repo without it is not read as a server |
| `test_rust_flags_streamable_http_on_every_interface` / `test_rust_flags_sse_server` | Rust: `StreamableHttpService::new` on `0.0.0.0` and `SseServer::serve` fire at the constructor line |
| `test_rust_flags_sse_server_new` | `SseServer::new(config)` fires at its line; the same call in a comment or a string is silent |
| `test_rust_auth_wired_across_three_files` | transport, router assembly and an auth layer applied through a function in three modules: credited; without the auth module it fires at the transport's file |
| `test_rust_turbofish_and_qualified_constructors_fire` | a turbofish (nested generics too) and a path-qualified constructor still fire |
| `test_rust_loopback_bind_exempts` / `test_rust_loopback_in_an_mcp_path_file_exempts` | FP-bait: every loopback form, a `format!` template (elm-mcp's shape), and a default host on an `mcp` path (tfmcp's shape) |
| `test_rust_loopback_only_in_a_comment_does_not_exempt` | a loopback address in a comment does not exempt |
| `test_rust_inbound_auth_anywhere_credits` | FP-bait: header reads under any path, `&AUTHORIZATION`, `.as_str()`, a presence check that answers 401, a returned 401, `ValidateRequestHeaderLayer`, `AsyncRequireAuthorizationLayer`, a `TypedHeader<Authorization<Bearer>>` extractor (turbofish too) |
| `test_rust_outbound_auth_does_not_credit` | a reqwest 401 match arm (the calibration finding), a 401 comparison or pattern, an outbound Bearer header, a `reqwest::header::AUTHORIZATION` read, a client's `contains_key` before its own insert, and `["authorization"]` index reads of a response, a JSON body or a `json!` map named `headers` do not credit |
| `test_rust_inbound_auth_scan_is_linear_on_hostile_whitespace` | the header arm stays linear on a long run of spaces after `.get(` |
| `test_rust_auth_only_in_a_comment_or_a_test_does_not_credit` | auth in a comment, under `tests/`, or in a `*_test.rs` file does not credit |
| `test_rust_transport_only_in_a_doc_comment_or_string_is_silent` / `test_rust_transport_in_an_example_is_not_anchored` | FP-bait: a constructor named only in a doc comment or a string, and a server under `examples/` |
| `test_rust_pragma_silences_the_file` / `test_rust_pragma_inside_a_string_does_not_silence` | the `//` pragma works as a comment only |
| `test_rust_transport_scan_is_linear_on_hostile_generics` | the bounded generic arm stays linear on an unclosed turbofish at every position |
| `test_detect_mcp_rust_from_cargo_toml` / `test_detect_mcp_rust_ignores_a_vendored_cargo_toml` / `test_detect_mcp_rust_needs_rust_source` (`tests/test_detect.py`) | the `mcp-rust` feature: dependencies, workspace, target and renamed tables fire; dev and build dependencies, the crate's own manifest, a longer crate name and a comment do not; a vendored Cargo.toml or a repo with no `.rs` file does not count |
| `test_detect_mcp_go_from_go_mod` / `test_detect_mcp_go_ignores_a_vendored_go_mod` (`tests/test_detect.py`) | the `mcp-go` feature from go.mod: block, one-line and commented requires fire, and a require after another directive's block closes; indirect, comment, replace, a longer path, the SDK's own module and a module listed in an `exclude`/`replace`/`retract` block do not; a vendored go.mod does not count |

## Known bypasses

- **JS/TS credits read live code (#1055).** The loopback bind and the auth marker used to be read from the raw text, so `// TODO: Authorization not wired yet` or `console.log('TODO: add Bearer auth')` silenced a CRITICAL. Both now need a live-code anchor (`js_code_matches`), and the transport call does too. A marker inside a string literal that is one whitespace-free token still credits (`'Bearer '`, `'x-api-key'`, `'x-mcp-api-key'`, `process.env['MCP_API_KEY']`, `'express-oauth2-jwt-bearer'`, `'./middleware/requireAuth'`), because a header name, scheme, env key, package name or module path is a string by nature. The same word inside a sentence (a literal with inner spaces) does not, and neither does a comment. Accepted residuals: any other one-token literal holding a marker credits too, which covers a URL (`'https://example.com/oauth/callback'`), an error code (`'missing_authorization'`, `'Authorization-header-missing'`) and a one-token log key (`'TODO:add-Bearer-auth'`, pinned by `test_js_single_token_log_literal_credits_accepted_trade`); every such literal also credited on main, so the rule is never wider than before (PR #1126 round-2 N2); the Python branch still reads raw text, so a `# Bearer` comment silences it (the #424 family); and the anchor mask inherits the #543 sub-lexer residual: a `{` inside a regex or comment in one `${...}` substitution, then a `}` in a later one, rebalances the frame, so the code between the two reads as template text and an anchor there is not code (the accepted trade pinned by `test_strip_js_comments_anchor_mask_balanced_desync_masks_code_accepted_trade`).

- **JS/TS coverage is narrower than the Python rule's own HTTP-transport vocabulary.**
  The JS/TS sink list (`SSEServerTransport`/`app.listen(`/`createServer(`) does not include a
  JS/TS equivalent of `StreamableHTTPServerTransport`/`sse_app(` — a Node/TS server using only
  the TypeScript SDK's `StreamableHTTPServerTransport` class directly (not wrapped in an
  Express/Hono `app.listen(`) is not recognized. Accepted scope boundary, matching the sink set
  sentrymcp's own `MCPA-AUTH-NOAUTH-JS-001` ships with.
- **An MCP server reached only through a local re-export.** The JS/TS same-file signal needs an
  import from `@modelcontextprotocol/sdk/server/...`, a transport class, or `new McpServer(`. A
  file that does `import { McpServer } from './mcp/index.js'` and constructs the server elsewhere,
  then calls `app.listen(`, carries none of them and is not flagged (round 3 of the #1058 review).
- **Config/CLI/Dockerfile-launched exposure is not covered.** CVE-2026-23744 (MCP Inspector) was
  reached via a config file or CLI flag (`--host 0.0.0.0`), not Python source at all — this guard
  only reads `.py` source files, not `mcp.json`/Docker Compose/Dockerfiles.
- **Whole-file marker check, not a real trust-boundary proof.** A file that imports
  `TokenVerifier` for cosmetic/unused reasons, or checks `Authorization` on an unrelated route,
  silences a genuinely unauthenticated MCP transport in the same file — the guard has no
  data-flow tracking to confirm the marker actually gates the transport in question.
- **Indirection.** A host value assembled from config/env and passed through a variable
  (`host = get_config("bind_host"); app.run(transport="sse", host=host)`) is not resolved back to
  its source — the guard only recognizes a `host=` literal string directly on the call.
- **A call inside `.run(` before `transport=`.** The `[^)]` body stops at the first `)`, so
  `mcp.run(host=os.getenv("HOST"), transport="sse")` or `port=int(os.environ["PORT"])` ahead of
  `transport=` hides the transport. For a high-level FastMCP server, that `.run(` is the only
  transport signal, so the file goes silent. Putting `transport=` first is still detected. Tracked
  in #933.
- **`transport=` more than 2000 characters past `.run(`.** This is the ReDoS bound (see Detection
  design). A realistic 12-kwarg call is about 240 characters, so reaching the bound takes a very
  heavily commented call.

- **Go: the auth credit is repo-wide.** One inbound check anywhere in the repo silences every Go
  MCP transport in it, so an MCP route mounted outside the middleware that guards the rest of
  the app is not seen. CVE-2026-33032 (nginx-ui, an MCP message endpoint missing the middleware
  its sibling route had) had that shape, so this rule would not have caught it.
- **Go: auth text in an interpreted string credits.** The credit keeps `"..."` strings (the header
  read needs one), so a log line or error message that spells a whole check, such as
  `log.Print("r.Header.Get(\"Authorization\")")`, silences the rule. Raw strings and comments
  do not.
- **Go: auth that is off by default.** A middleware that lets every request through while its
  token setting is empty (xiaohongshu-mcp's `-token` flag, MCPJungle's dev mode) credits as auth.
- **Go: a loopback default kept in config.** The rule does not read config files or env
  defaults. A server whose only loopback default sits in a YAML file, or in Go code that is neither
  a bind-setting default nor on an `mcp` path, is flagged as if it listened on every interface (a
  false positive; the pragma is the answer).
- **Go: library code.** A package that builds an MCP handler for its callers to mount (no listener
  of its own) is read as a server and flagged (LumeWeb/mcpplane in the calibration).
- **Rust: the auth credit is repo-wide, as for Go.** One inbound check anywhere silences every rmcp
  transport in the repo (shuttle-examples in the calibration: a JWT example credits the MCP example
  next to it).
- **Rust: a renamed import.** `use rmcp::transport::StreamableHttpService as Svc; Svc::new(..)` is not
  read as a transport.
- **Rust: the reqwest exclusion is by name.** A renamed import (`use reqwest as rq;` then
  `rq::header::AUTHORIZATION`), another client crate's response read, or a user type with an
  `AUTHORIZATION` constant credits like a server's header read.
- **Rust: an address from config or the environment** is read as every interface (eva4, ai-hil-mcp in
  the calibration). The pragma is the answer when the deployment keeps it on loopback.
- **Rust: any loopback literal in the transport's file exempts it**, not only the one the server binds.
  A `"localhost:3000"` CORS origin or a `"127.0.0.1:6379"` Redis address next to a
  `TcpListener::bind("0.0.0.0:8000")` silences the rule, as it does for Go.
- **Rust: two renamed-dependency shapes are not detected.** A `[dependencies.mcp]` table with
  `package = "rmcp"` on its own line, and a multi-line inline table (`mcp = { version = "1",` then
  `package = "rmcp" }` on the next line), do not turn on `mcp-rust`; the one-line inline table does.

## What this guard does NOT prove

- That an auth marker's presence means authentication is *correctly* implemented — a
  `TokenVerifier` subclass that always returns `True`, or a Bearer-token check with a hardcoded
  bypass, silences this guard exactly like a real one would.
- That a loopback-bound server is safe from every angle — DNS rebinding (a separate, already-
  researched MCP gap class) can still reach a loopback-only server from a malicious webpage in a
  browser on the same host; this guard's loopback exemption is about direct network reachability,
  not DNS-rebinding-class attacks.
- That the underlying deployment has network-layer protections (a firewall, a VPN, a reverse
  proxy enforcing its own auth) this guard cannot see from source alone — those are legitimate
  reasons to use the pragma, not gaps this guard claims to close.

# Citations

[1] agentsec checklist item `4-mcp-transport-auth` (§4)
[2] OWASP:A01, OWASP:A07, OWASP-ASI:ASI04
[3] CVE-2026-59971 (mysql_mcp_server, CVSS 10)
[4] CVE-2026-44895 (GitLab MCP Server)
[5] CVE-2026-54618 (unauthenticated /mcp endpoint reaching a credential vault)
[6] sentrymcp `MCPA-AUTH-NOAUTH-JS-001` (zaydmulani09/sentrymcp)
[7] CVE-2026-33032 / GHSA-h6c2-x2m2-mwhf (nginx-ui, unauthenticated MCP endpoint)
[8] mark3labs/mcp-go `server.NewStreamableHTTPServer` / `server.NewSSEServer`; modelcontextprotocol/go-sdk `mcp.NewStreamableHTTPHandler`, `auth.RequireBearerToken`
