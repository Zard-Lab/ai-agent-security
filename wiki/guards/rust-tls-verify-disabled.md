---
type: Guard
title: "rust-tls-verify-disabled"
description: "Rust client turns TLS certificate or hostname verification off."
timestamp: "2026-12-23T00:00:00Z"
guard_id: "rust-tls-verify-disabled"
checklist_section: ["8"]
standards: ["CWE-295"]
---

# Rust client turns TLS certificate or hostname verification off

A Rust HTTP or TLS client built to accept any certificate, or a certificate for the wrong host,
trusts whatever answers: anyone on the network path can impersonate the server and read or change
every request, API keys and tokens included. The Rust sibling of `tls-verify-disabled` (Python/JS),
`go-tls-verify-disabled` and the Java, PHP and Ruby guards, on the same checklist item.

## The threat

reqwest, native-tls and rustls all verify by default; turning it off takes an explicit call. The
call is usually added to get past a self-signed certificate in development and then ships. An
attacker on a hostile Wi-Fi, a compromised proxy or a poisoned DNS answer presents any certificate,
and the client accepts it (CWE-295, Improper Certificate Validation).

## Why this guard fits the stack

The agent backends and MCP servers this project targets increasingly ship as Rust services and
CLIs (rmcp, axum, Tauri). They call LLM providers and internal APIs with bearer keys, which is
exactly what a man in the middle wants.

## Detection design

1. **`applies()` gate:** `"rust" in profile.features`.
2. **Files:** every product `.rs` file; test, bench and example targets are skipped
   (`is_nonproduct_path`). Matching runs on comment- and string-blanked code
   (`strip_rust_comments(..., strings="all")`).
3. **Rules (all HIGH):**
   - `danger-accept-invalid-certs`: `.danger_accept_invalid_certs(true)`, including the prefixed
     spellings `tls_danger_accept_invalid_certs` (reqwest 0.12+) and
     `with_danger_accept_invalid_certs` (mysql_async).
   - `danger-accept-invalid-hostnames`: the same for `danger_accept_invalid_hostnames(true)`.
   - `rustls-noop-verifier`: an `impl ServerCertVerifier for T` whose `fn verify_server_cert`
     body returns `ServerCertVerified::assertion()` and has no `Err(` call and no `?` (naming an error
     type such as `rustls::Error` does not count), so it can only
     succeed. A pinning verifier that can fail stays silent.
4. **Operator and test opt-ins are not reported:** the `true` must be a literal
   (`danger_accept_invalid_certs(cfg.insecure)` is silent), and a literal `true` inside an `if`
   block or `if` expression, a match arm, or a test item (`#[cfg(test)]`,
   `#[cfg(all(test, ...))]`, `#[test]`, `#[tokio::test]`) is gated. A `cfg` predicate is test-only
   only when it requires `test`: `#[cfg(not(test))]` is a release-only item and
   `#[cfg(any(test, feature = "x"))]` can be compiled into a release build, so both still fire.
   Nesting is evaluated, not word-matched: a predicate is test-only when it cannot be true in a
   build without `test` (the `test` leaf false, every other option free). So `not(not(test))` is
   test-only, while `all(unix, any(test, feature = "x"))` and `not(all(not(test), unix))`
   (`test || !unix`, a Windows release) are not. Options are treated as independent, so a
   self-contradiction like `all(unix, not(unix))` still fires (the safe direction). A predicate that
   does not parse (cut by the 200-character cap, unbalanced) is not test-only, so the finding stays. The
   no-op verifier rule uses the same gate: a verifier in a `#[cfg(test)]` item (on the `impl` or an
   enclosing `mod`) is silent. A call in a `match`
   scrutinee is not an arm and still fires, and so does a call in the `else` branch of a gated `if`
   (`if v { ok() } else { b.danger_accept_invalid_certs(true) }`): the `else` is usually the
   default path.
5. **Pragma:** `// security: allow-rust-tls-verify-disabled` on the finding's line or the line
   above (`dialect="rust"`, a comment only).
6. **Severity/standards:** `high`, `["CWE-295"]`. Maps to `8-tls-verify-disabled`.

**Real-world check (2026-12-23).** 40 GitHub code-search hits for
`danger_accept_invalid_certs(true)`: 23 fire in product code, about half of them security
scanners that turn TLS checks off on purpose (scant3r, NtHiM, lorsrf, enumrust, chameleon), the rest
API clients and local dev tools with an unconditional override. 16 are gated or test-only and stay
silent (rust-imap, rsspls, patela: `if insecure { ... }`; pg_doorman: a configured sslmode match
arm; oxide.rs, mysql_async and others: gated the same ways). 1 is under `examples/` and is not
scanned. The prefixed spellings, the `if` expression, the match arm and the feature-gated test
module each came from this sample.

## When NOT to flag

- A value the operator controls (`danger_accept_invalid_certs(cfg.insecure)`), or a literal
  `true` behind an `if`, a match arm or a test gate.
- A custom `ServerCertVerifier` that returns an error on mismatch (key pinning).

## Tests

| Test | What it checks |
|---|---|
| `test_danger_methods_with_a_literal_true_fire` / `test_prefixed_spellings_fire` | both methods, multi-line builders, and the `tls_`/`with_` spellings fire high |
| `test_finding_anchors_on_the_method_line` | the finding points at the call's line |
| `test_safe_or_configurable_builders_are_silent` | FP-bait: `false`, a config value, a comment, a string, `add_root_certificate` |
| `test_rustls_noop_verifier_fires` / `test_a_verifier_with_an_error_path_is_silent` | the no-op verifier fires; one with `Err` or `?` does not |
| `test_a_non_test_cfg_item_still_fires` / `test_a_test_only_cfg_item_is_silent` | `not(test)`, `any(test, ...)`, a feature cfg and nested production forms (`all(unix, any(test, ...))`, `all(not(any(test, ...)), unix)`, `not(all(not(test), unix))`) and an unparseable predicate fire; `test`, `all(test, ...)`, `any(test, all(test, unix))` and `not(not(test))` are gated |
| `test_a_noop_verifier_in_a_test_only_item_is_silent` / `..._in_a_release_only_item_still_fires` | the verifier follows the same test gate, on the impl or its module |
| `test_a_verifier_that_only_names_an_error_type_still_fires` | `Option<rustls::Error>` in the body is not an error path |
| `test_gated_or_test_only_calls_are_silent` / `test_if_expressions_match_arms_and_test_items_are_gated` | FP-bait: rust-imap's and patela's `if`, pg_doorman's match arm, `#[cfg(test)]`, `#[cfg(all(test, ...))]`, `#[tokio::test]` |
| `test_an_unconditional_call_beside_a_gated_one_still_fires` / `test_a_call_in_a_match_scrutinee_is_not_gated` | the gating does not spread to an ungated call |
| `test_test_and_example_targets_are_not_scanned` | `tests/` and `examples/` |
| `test_pragma_on_the_line_or_above_silences` / `test_pragma_in_a_string_does_not_silence` | the `//` pragma works as a comment only |
| `test_applies_only_with_rust` | the `applies()` gate |

## Known bypasses

- **A call inside a `macro_rules!` body is gated** by its `=>` arms, so a macro that builds an
  insecure client is silent.
- **A verifier with an `Err(` only in a dead branch** (`if false { return Err(..) }`) and one using
  an aliased `ServerCertVerified` import (`use ... ServerCertVerified as Good`) are silent.
- A builder method called through a helper of another name, or a value that is `true` only at
  run time (`let skip = true; b.danger_accept_invalid_certs(skip)`).
- An `if` whose condition is always true (`if true {`) is still read as an opt-in.
- A custom `ServerCertVerifier` that accepts everything through a helper function (no
  `ServerCertVerified::assertion()` in its own body).
- hyper-rustls / tokio-rustls configs built with other dangerous APIs are not read.

## What this guard does NOT prove

- That a gated opt-in is never turned on in production: the flag behind the `if` may default to
  on.
- That verification is correct when it is on (a wrong root store, a pinned key that is stale).

# Examples

```rust
// Fires: rust-tls-verify-disabled/danger-accept-invalid-certs
let client = reqwest::Client::builder().danger_accept_invalid_certs(true).build()?;

// Silent: an operator opt-in
let mut b = reqwest::Client::builder();
if cfg.insecure_tls {
    b = b.danger_accept_invalid_certs(true);
}
```

# Citations

- reqwest `ClientBuilder::danger_accept_invalid_certs`: https://docs.rs/reqwest/latest/reqwest/struct.ClientBuilder.html
- rustls `ServerCertVerifier`: https://docs.rs/rustls/latest/rustls/client/danger/trait.ServerCertVerifier.html
- CWE-295, Improper Certificate Validation: https://cwe.mitre.org/data/definitions/295.html
