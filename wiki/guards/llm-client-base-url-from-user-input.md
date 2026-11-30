---
type: Guard
title: "llm-client-base-url-from-user-input"
description: "LLM SDK client base URL taken from request input (SSRF + API-key theft)."
timestamp: "2026-11-21T00:00:00Z"
guard_id: "llm-client-base-url-from-user-input"
checklist_section: ["3a"]
standards: ["OWASP:A10", "CWE-918"]
---

# LLM SDK client base URL taken from request input (SSRF + API-key theft)

_Author — 2026-11-21_

---

## The threat

**CWE-918 (SSRF), OWASP:A10.** `OpenAI(api_key=KEY, base_url=body["base_url"])` sends the provider API
key, as `Authorization: Bearer`, to whatever host the caller names, and lets the caller reach internal
addresses through the server's network position. **Who reaches it:** any caller of the route or flow that
accepts a "custom endpoint" field. **To what effect:** theft of the server's LLM key plus SSRF to
metadata or internal services. Mined from GHSA-hx55-h48h-7rw9 (a chat-model node whose base path came
from the node input; the fix added a deny-list check before building the client).

`ssrf-general` and `js-ssrf` do not see it: the sink is a constructor keyword on an LLM client, not
`requests.get` / `fetch`.

## Detection design

1. **`applies()`** — python, javascript or typescript in the stack.
2. **Python (AST, one function at a time).** A function is request-facing when it is route-decorated
   (`@app.post`, `@router.get`, ...) or takes `request`/`req`/`body`/`payload` or a `Request`-annotated
   parameter (`Depends`, `db`, `session`, `user` parameters excluded). Names assigned from those
   parameters are tainted for three passes. A finding needs an LLM client constructor/call
   (`OpenAI`, `AsyncOpenAI`, `AzureOpenAI`, `Anthropic`, `ChatOpenAI`, `ChatAnthropic`, `ChatOllama`,
   `litellm.completion`, ...) with `base_url`, `api_base`, `openai_api_base`, `azure_endpoint`, ... whose
   value uses a tainted name.
3. **JS/TS.** `new ChatOpenAI|OpenAI|Anthropic|ChatAnthropic|ChatOllama|...( ... )` whose `baseURL`,
   `basePath`, `openAIApiBase`, `azureOpenAIEndpoint`, `endpoint` value (including the shorthand form)
   is `req.`/`request.`/`body.`/`nodeData.inputs`/`params`/`query` data or a name assigned from it.
4. **Suppressed** when a URL validator is applied to the same value that reaches the client: in Python, a
   `validate_url(x)` call whose argument shares a derived variable, source text or lookup key with the kwarg and
   that runs before the client on every path (an `if` condition such as `if not validate_url(u): raise` counts; a
   call inside an `if` body, a loop or an `except` does not; a `with` body counts unless it is `suppress(...)`, and a
   `try` body counts only when every handler re-raises, returns, or calls `abort()`/`exit()` bare or on `sys`/`os`/`flask`), or `url = validate_url(x)` (awaited or not)
   when the kwarg reads only that variable (`url`, `f"{url}/v1"`, `url.rstrip("/")`, `urljoin(url, "/v1")`; a
   called function such as `str` or `urljoin` is not a second variable unless the function binds it or it is
   request-shaped, so `urljoin(url, request.args.get("p"))` still fires), the assignment is the
   variable's last binding before the client and runs on every path, and the callee is exactly a validator name
   (`validate_url_format` is not; `_validate_url` and `validate_url_or_raise` are). For the assignment form, a
   reassignment after it or `url + body[...]` does not silence; the call form does not track reassignment. In JS/TS
   when the window (80 lines before to 25 after the call) calls a URL validator
   (`checkDenyList`, `validate_url`, `is_safe_url`, `is_allowed_url`, `allowlist` helpers, an
   allow-list membership test on the hostname), when the value is settings/env/literal, or with
   `# security: allow-llm-client-base-url-from-user-input` (`//` in JS/TS) anywhere in the file.
5. **Severity / rule / standards** — HIGH, `llm-client-base-url-from-user-input/user-controlled-base-url`,
   `["OWASP:A10", "CWE-918"]`.

## When NOT to flag

- Base URL from settings, environment variables or a literal.
- A helper that merely takes a `base_url` parameter and is not itself request-facing.
- A validator applied to the same value (statement form or `url = validate_url(x)`).

## Tests

| Test | What it checks |
|---|---|
| `test_py_route_body_base_url_fires` | Planted: route handler passes `body["base_url"]` to `OpenAI(...)` (**verified_by**). |
| `test_py_indirect_name_and_langchain_kwarg_fire` | Bypass: value flows through `request.json()` and a local name into `ChatOpenAI(openai_api_base=...)`. |
| `test_py_settings_literal_and_non_request_function_silent` | FP-bait: settings value, literal URL, non-request helper. |
| `test_py_validator_in_function_silences` | FP-bait: `validate_url(...)` in the same function. |
| `test_py_pragma_silences` | Pragma. |
| `test_ts_nodedata_input_base_url_fires` | Planted TS: `nodeData.inputs` base path into `new ChatOpenAI`. |
| `test_ts_deny_list_check_or_constant_silent` | FP-bait: `checkDenyList(...)` / env constant. |
| `test_ts_pragma_silences` | Pragma. |

## Known bypasses

- Taint is name-based inside one function: a URL passed in through another function's parameter, or read
  from a database row the user previously wrote, is not followed.
- A validator that is called but whose result is ignored still silences the finding.
- Clients not in the constructor list (a hand-rolled `httpx` call) are the job of `ssrf-general`.

## What this guard does NOT prove

A silent guard does not prove the base URL is safe, only that no request-derived value reaches a known LLM
client's endpoint keyword without a validator call in the same function.

# Citations

[1] agentsec checklist item `3a-ssrf-general` (§3a)
[2] OWASP:A10
