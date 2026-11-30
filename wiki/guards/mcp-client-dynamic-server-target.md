---
type: Guard
title: "mcp-client-dynamic-server-target"
description: "An MCP client spawns or connects to a server chosen from request data."
timestamp: "2026-11-21T00:00:00Z"
guard_id: "mcp-client-dynamic-server-target"
checklist_section: ["4"]
standards: ["CWE-78", "CWE-918", "OWASP-LLM:LLM06", "OWASP:A10"]
---

# MCP client spawns or connects to a server chosen from request data

_Author — 2026-11-21_

---

## The threat

**CWE-78 (OS Command Injection), CWE-918 (SSRF), OWASP-LLM:LLM06, OWASP:A10.** A gateway, proxy or
agent host that lets a caller choose WHICH MCP server to start is a remote command execution
endpoint: the stdio transport runs `command`/`args` as a local process, so a request-controlled
value is arbitrary code execution as the host. Letting the caller choose the URL of an SSE or
streamable-HTTP client is an SSRF primitive (cloud metadata, internal services) and lets an
attacker's own server feed tool descriptions and results to the model.

- **WHO reaches it:** any caller of the route, tool or handler that builds the client.
- **WITH WHAT PRIVILEGE:** the host process, which usually holds provider keys and cloud roles.
- **TO WHAT EFFECT:** arbitrary command execution, internal network reach, tool-description
  injection.

Mined from SecureAI-Scan's dynamic MCP server command and URL rules. Probed first: with
`StdioServerParameters(command=body['command'])` in a FastAPI route, no existing guard reported
it. `mcp-marketplace-fetch-stdio-spawn` needs a network fetch in the same function and
`mcp-stdio-no-sanitizer` is a repo-wide structural check.

## Why it's often introduced

"Connect to any MCP server" features (a hosted playground, a multi-tenant gateway, an agent that
takes a server config from the UI) pass the user's JSON straight into the client constructor:

```python
@app.post("/connect")
async def connect(body: ConnectBody):
    params = StdioServerParameters(command=body.command, args=body.args)
```

## Detection design

1. `applies()` requires the `mcp` stack feature, like `mcp-marketplace-fetch-stdio-spawn`.
2. Scans `.py` and `.ts`/`.tsx`/`.js`/`.mjs`/`.cjs` files, skipping non-product paths
   (`is_nonproduct_path`). Pragma checked per file through `pragma_present`.
3. **Python (AST, per function).** Taint seeds: the names `request`/`req`/`ctx`, plus every
   parameter of a route handler (decorator attribute `get`/`post`/`put`/`patch`/`delete`/`route`/
   `api_route`/`websocket`) except those defaulting to `Depends(...)`/`Security(...)`. Taint
   propagates through assignment (tuple unpacking included), attribute access, subscripts of
   tainted values, f-strings, containers and calls with tainted arguments or a tainted receiver
   (`request.json()`). Clean by design: a lookup INTO a clean table (`ALLOWED[name]`,
   `REGISTRY.get(name)`), a call to a function named `validate*`/`sanitiz*`/`*allowlist*`/
   `*whitelist*`, a comparison result, and a name tested with `in`/`not in` against a clean
   collection anywhere in the function.
4. **Python sinks.** `StdioServerParameters`, `StdioClientTransport`, `MCPServerStdio`
   (positional args, or the `command`/`args`/`params` keywords) give **stdio-spawn**;
   `sse_client`, `streamablehttp_client`, `streamable_http_client`, `SSEClientTransport`,
   `StreamableHTTPClientTransport`, `MCPServerSse`, `MCPServerStreamableHttp` (first positional,
   `url=` or `params=`) give **remote-url**.
5. **TS/JS (bounded text pass).** On the comment-and-string-blanked view, `new StdioClientTransport(`
   gives stdio-spawn and `new SSEClientTransport(`/`new StreamableHTTPClientTransport(` gives
   remote-url when the balanced argument text contains `req`/`request` (`ctx` is not a TS root; `ctx.request` still
   counts), or an identifier
   declared (`const`/`let`/`var`, destructuring included) from them within the preceding 3000
   characters. Lookups into non-request containers (`ALLOWED[name]`, `TABLE.get(name)`) and
   identifiers tested with `.has(`/`.includes(`/`in` are discounted. For `StdioClientTransport({...})` every
   property and spread is examined (quoted keys included) except `cwd`, `stderr`, `timeout`, `signal`, `encoding`,
   `shell`, `name` and `version`; `env` counts only when it names `req`/`request` directly, so an `env` given as
   a variable holding request data (`env: e`) is not seen. The Python path still seeds `ctx`.
6. Severities and rules: `mcp-client-dynamic-server-target/stdio-spawn` HIGH (`CWE-78`,
   `OWASP-LLM:LLM06`, `OWASP-ASI:ASI05`); `mcp-client-dynamic-server-target/remote-url` MEDIUM
   (`CWE-918`, `OWASP:A10`, `OWASP-ASI:ASI04`). Findings carry `path:line` of the sink.
7. Opt-out: `# security: allow-mcp-client-dynamic-server-target` (Python) or
   `// security: allow-mcp-client-dynamic-server-target` (JS/TS) as a comment, whole file.

## When NOT to flag

- A fixed command or URL, however the request is used elsewhere in the function.
- A caller-supplied NAME mapped through a fixed table (`SERVERS[name]`), or rejected unless it is
  in a fixed collection.
- Values from config, settings or environment variables.
- Test, example and fixture paths.
- An audited gateway, with the pragma comment above.

## Tests

| Test | What it checks |
|---|---|
| `test_request_value_reaching_stdio_spawn_fires` | Direct, inline, aliased/indirect, f-string, route-parameter and `ctx` flows into stdio sinks |
| `test_static_or_allowlisted_stdio_target_is_safe` | Fixed command, table lookup, membership check, config, `Depends()` parameter, validator |
| `test_request_value_reaching_client_url_fires` / `test_static_or_allowlisted_client_url_is_safe` | SSE / streamable-HTTP URL flow vs fixed or table-selected URL |
| `test_sink_without_request_in_other_function_is_isolated` | Taint is per function |
| `test_ts_request_value_reaching_stdio_transport_fires` / `test_ts_request_value_reaching_client_url_fires` | TS direct, destructured and one-hop flows |
| `test_ts_static_or_allowlisted_target_is_safe` | Static, lookup, `.has` validation, commented-out and quoted code |
| `test_pragma_suppresses_python` / `test_pragma_suppresses_ts` / `test_test_paths_are_skipped` / `test_applies_only_to_mcp` / `test_syntax_error_file_is_skipped` | Plumbing |

## Known bypasses

- Taint is intra-function. A request value passed as an argument to a helper that builds the
  parameters, or stored on `self`/a module global and read elsewhere, is not followed.
- Only simple assignment propagates; taint lost through a loop variable, a comprehension target,
  `setattr`, a dict update or a callback is missed.
- The validator and membership exemptions are structural, not semantic: a function named
  `validate_*` that does not validate, or an `in` check whose result is ignored, silences the
  finding.
- Route handlers are recognised by decorator attribute name only; a handler registered with
  `add_api_route` or a class-based view is seeded only through `request`/`req`/`ctx`.
- The TS pass is textual: a request value reaching the constructor through a helper in another
  scope or beyond 3000 characters back is missed, and a same-named variable from a different
  function can cause a rare false positive.

## What this guard does NOT prove

Silence does not mean the client targets are safe: a server chosen from a database row the caller
can write, from a config file the caller can upload, or from another MCP server's response is a
related risk this guard does not follow, and it does not check what an allowlisted server may do.

# Citations

[1] agentsec checklist item `4-mcp-client-dynamic-server-target` (§4)
[2] CWE-78, CWE-918, OWASP-LLM:LLM06, OWASP:A10
[3] `mcp-marketplace-fetch-stdio-spawn` and `mcp-stdio-no-sanitizer` (the sibling checks this complements)
