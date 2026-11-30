---
type: Guard
title: "litellm-proxy-config"
description: "A LiteLLM proxy config YAML hardcodes a credential or uses cleartext HTTP to a remote api_base."
timestamp: "2026-11-21T00:00:00Z"
guard_id: "litellm-proxy-config"
checklist_section: ["4"]
standards: ["OWASP:A02", "CWE-798", "CWE-319", "OWASP-LLM:LLM06"]
---

# LiteLLM proxy config hardcodes a credential or uses cleartext HTTP

_Author — 2026-11-21_

---

## The threat

**CWE-798 (Hard-coded Credentials), CWE-319 (Cleartext Transmission), OWASP:A02, OWASP-LLM:LLM06.**
A LiteLLM proxy is configured by one YAML file checked in next to the compose file or Helm chart.
A literal `master_key`, `salt_key` or provider `api_key` in it is a committed credential: readable
by anyone with repository access, kept in git history after a rotation, and, for the `master_key`,
the admin credential of the whole gateway (it mints virtual keys and reads every team's spend and
logs). An `api_base: http://...` to a remote host sends prompts, completions and the provider key
(an `Authorization` header) across the network unencrypted.

- **WHO reaches it:** anyone who can read the repo, a CI log or a leaked copy; for the cleartext
  hop, anyone on the network path to the upstream.
- **WITH WHAT PRIVILEGE:** the gateway admin (master key) or the provider account behind the key.
- **TO WHAT EFFECT:** spend against the provider key, admin control of the gateway, and
  interception of prompt data.

Mined from SecureAI-Scan's LiteLLM config scanner (hardcoded secret and cleartext `api_base`
rules), after probing every existing guard with a planted config: none reported it.

## Why it's often introduced

The proxy docs show `master_key: sk-1234` and a literal provider key in the quick-start config.
Copying that file into a repo and "fixing it later" commits the secret. The existing
`hardcoded-llm-provider-key` guard only reads `.py`/`.go` files and only matches provider prefixes
(`sk-`, `AIza`, ...), so a YAML `master_key` with a random value is invisible to it.

```yaml
model_list:
  - model_name: gpt-4o
    litellm_params:
      model: openai/gpt-4o
      api_key: k9Qz7vLm2XpR8sTd4WcN1bYh        # literal
general_settings:
  master_key: Zp4Rt8Kw3NvB6mLq9XeS2uCa          # literal
```

## Detection design

1. `applies()` returns `True`; the structural gate is in `run()`.
2. Scans every `.yaml`/`.yml` file (`iter_files`). A file is a proxy config only when it has a
   column-0 `model_list:` key AND a `litellm_params:` key, which keeps the key-name rule off every
   other YAML file.
3. A line-based, indentation-aware scan tracks the enclosing mapping keys (no YAML dependency;
   comments are blanked first). Block mappings and `- ` list items are handled; flow-style
   `{api_key: ...}` mappings and anchors are not.
4. **hardcoded-credential** (HIGH; MEDIUM under a test/example path via
   `is_nonproduct_path(..., credential_scan=True)`): inside a `litellm_params`,
   `general_settings`, `environment_variables` or `credential_values` block, a key matching
   `api_key`/`master_key`/`salt_key` or ending `_api_key`/`_key`/`_token` holds a literal. Skipped:
   `os.environ/NAME` and secret-manager references (`aws_secret_manager/`, `azure_key_vault/`,
   `google_secret_manager/`, `hashicorp_vault/`), `${VAR}`/`$VAR`/`{{ }}`/`<...>` templating,
   placeholder words (`your`, `example`, `changeme`, `fake`, `dummy`, `xxx`, `here`, ...,
   mirroring `hardcoded-llm-provider-key`), values shorter than 12 characters (so the
   documentation's `sk-1234` stays quiet), values with at most three distinct characters, and
   key-NAME fields (`key_file`, `key_path`, `key_id`, `key_name`). Standards:
   `OWASP:A02`, `CWE-798`, `OWASP-LLM:LLM06`.
5. **cleartext-api-base** (MEDIUM): `api_base` under `litellm_params` is `http://` to a public
   host. Not flagged: loopback, `0.0.0.0`, single-label service names (`http://ollama:11434`),
   private or link-local addresses, and `.local`/`.internal`/`.svc`/`.cluster.local` names. Standards:
   `OWASP:A02`, `CWE-319`, `OWASP-LLM:LLM06`.
6. Opt-out: `# security: allow-litellm-proxy-config` as a YAML comment, whole file.

## When NOT to flag

- `api_key: os.environ/OPENAI_API_KEY` and secret-manager references, the intended pattern.
- Documentation or scaffold values: `fake-key`, `sk-1234`, `your-key-here`, `changeme`.
- `http://` to localhost, a compose service name or a private network address.
- Any YAML file that is not a proxy config (no top-level `model_list` plus `litellm_params`).
- An audited case, with the pragma comment above.

## Tests

| Test | What it checks |
|---|---|
| `test_literal_api_key_fires` / `test_literal_master_key_and_salt_key_fire` / `test_credential_key_variants_fire` | Literal credential under several key shapes, with `path:line` |
| `test_nested_environment_variables_block_fires` | A secret in `environment_variables` still fires |
| `test_reference_or_placeholder_is_safe` | env/secret-manager references, templating, placeholders, short values, key-name fields |
| `test_key_outside_litellm_scopes_is_safe` / `test_non_litellm_yaml_is_safe` / `test_comment_only_secret_is_safe` | Scope, structural gate, comments |
| `test_credential_under_test_path_is_downgraded` | Test path reports MEDIUM |
| `test_cleartext_remote_api_base_fires` / `test_internal_or_https_api_base_is_safe` / `test_api_base_outside_litellm_params_is_safe` | Cleartext hop to a public host vs https, loopback, internal names |
| `test_pragma_suppresses` / `test_pragma_quoted_in_a_scalar_does_not_suppress` | Pragma only counts as a comment |
| `test_yml_extension_is_scanned` / `test_guard_applies_universally` | Plumbing |

## Known bypasses

- Flow-style mappings (`litellm_params: {api_key: ...}`), YAML anchors/merge keys and multi-line
  scalars are not parsed.
- A credential in a key the name rule does not match (`token_value`, `credentials`), or in a
  Python-built LiteLLM `Router(...)` call, is outside this guard.
- A real secret that contains a placeholder word as a standalone token, or is under 12 characters,
  is treated as a placeholder. Hostnames without a dot are treated as internal, so a public
  single-label name resolved by search domain is missed.
- A config split across included files is judged per file; a file with no `model_list` of its own
  is not recognised.

## What this guard does NOT prove

Silence does not mean the proxy is safely configured: it says nothing about `master_key`
strength when it IS read from the environment, missing `general_settings` auth, open admin routes,
guardrail coverage, or whether an `https://` upstream validates certificates.

# Citations

[1] agentsec checklist item `4-litellm-proxy-config` (§4)
[2] CWE-798, CWE-319, OWASP:A02, OWASP-LLM:LLM06
[3] `hardcoded-llm-provider-key` (the `.py`/`.go` provider-prefix sibling whose placeholder rules this mirrors)
