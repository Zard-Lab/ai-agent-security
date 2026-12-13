---
type: Guard
title: "updater-integrity-disabled"
description: "A desktop app's auto-updater is configured to accept an update it cannot verify, unsigned or over plain HTTP."
timestamp: "2026-12-12T00:00:00Z"
guard_id: "updater-integrity-disabled"
checklist_section: ["8"]
standards: ["OWASP:A08", "CWE-494", "CWE-319"]
---

# A desktop app's auto-updater accepts an update it cannot verify

## The threat

An auto-updater is a remote-code-execution channel the vendor opens on purpose: whatever the update
feed serves, the app downloads, installs and runs, usually with the user's full rights. It has two
protections, the channel (HTTPS) and the check that the payload was signed by the publisher. A
setting that turns either one off lets an attacker who can reach the feed (a hijacked domain, a
captive network, a compromised CDN path) replace the update with their own program.

Real cases: electron-updater's Windows signature check was bypassable (CVE-2024-39698, and the 2020
signing bypass reported by Doyensec); the 2016 Sparkle plain-HTTP feed attack; and the 2025-26
Notepad++ incident, where an unsigned manifest let updates be redirected. AI desktop clients that
ship with the signature check off exist in the wild (two found when this guard was designed). The
findings carry OWASP A08 (software and data integrity failures), CWE-494 and, for plain HTTP, CWE-319.

## Why it's often introduced

A developer without a code-signing certificate turns the check off to make updates work in testing
and ships the setting. A Tauri or Sparkle feed is pointed at an `http://` staging host and never
moved. `allowDowngrade` is left on after a rollback.

## Detection design

1. `applies()`: the profile has the `electron`, `tauri` or `sparkle` feature. `tauri` is a
   `tauri.conf.json`, `tauri.conf.json5` or `Tauri.toml` in the repo; `sparkle` is an `Info.plist`
   that names `SUFeedURL`.
2. Config files only, found by name: `package.json` and `electron-builder.{yml,yaml,json,json5,
   toml}`, `app-update.yml`, `dev-app-update.yml`; the three Tauri names; `Info.plist`. A README or
   doc that quotes a setting is never read. A file under a test, example or fixture path is skipped.
3. Comments are blanked per format first (hash comments for YAML and TOML, JS comments for JSON and
   JSON5, XML comments for a plist), so a commented-out setting stays silent.
4. Rules:
   - `verify-signature-disabled` (high): `verifyUpdateCodeSignature` set to `false`.
   - `downgrade-allowed` (medium): `allowDowngrade: true` in an electron-builder config, or
     `allowDowngrade = true` in the main process of an `electron-updater` app.
   - `plain-http-feed` (high): an electron-builder `url` inside `publish`, or a Sparkle `SUFeedURL`,
     that starts with `http://`. The `publish` scope holds in every format: a bracketed value in JSON,
     JSON5 or flow YAML, an indented YAML block, a TOML table. `extraMetadata.url` or `repository.url`
     is not a feed. `app-update.yml` and `dev-app-update.yml` are the feed setting itself, so their
     top-level `url` counts.
   - `tauri-insecure-transport` (high): `dangerousInsecureTransportProtocol` set to `true` inside the
     `updater` settings. Its http endpoints are not reported again: one cause, one finding.
   - `tauri-http-endpoint` (medium): without that flag, an `http://` entry in the updater's
     `endpoints`. A release build refuses it [5], so the app stops updating; it is not a path to
     a swapped update.
   - `localhost`, loopback, `0.0.0.0` and `*.localhost` hosts are skipped, with an optional port that
     may be a template (`${PORT}`, `{{port}}`). Locality is judged on the file text, not on the
     captured URL, and fails closed: after the host and port there must be a path, query or fragment,
     or the end of the value as it was opened (the closing quote; for a bare YAML value the end of the
     line, with no deeper-indented line folding in, or in a flow mapping a `}`, `]` or `, `).
     Anything else fires, so `http://localhost@evil.com/`, `http://localhost,x@evil.com/` and
     `url: http://localhost x@evil.com` are reported, as is a YAML `'http://localhost''@evil.com/'`
     (`''` is an escaped quote, not the end of the value). Failing closed has two known false
     positives: a loopback URL inside a longer Tauri endpoint string with nothing after the host
     (`"https://x.test/?u=http://localhost"`), and a multi-line flow mapping whose `url` line has
     more entries after a `, `. Opt those out with the pragma below. In YAML, `publish` may carry an
     anchor or a tag (`publish: &feed`).
5. Opt-out, as a comment anywhere in the file, read through `pragma_present`:
   `# security: allow-updater-integrity-disabled` (YAML, TOML) or
   `// security: allow-updater-integrity-disabled` (JSON5, JS). A plain `.json` and a `.plist` have
   no comment dialect, so the text is matched raw there. The reach is the whole file, pinned in
   `tests/test_pragma_anchoring.py::_FILE_SCOPED_PRAGMA`.
6. Standards: `OWASP:A08`, `CWE-494`, plus `CWE-319` for the plain-HTTP rules.

## When NOT to flag

A development update server on `localhost` is not a channel an attacker can sit on. A deliberate
rollback build may carry `allowDowngrade` for one release. Record either with the pragma comment
and a reason next to it.

## Tests

| Test | What it checks |
|---|---|
| `test_electron_builder_signature_check_off_fires_high_in_package_json` | the signature check off fires high, with the line |
| `test_electron_builder_yaml_signature_off_and_downgrade` | YAML config, both rules, medium for the downgrade |
| `test_signature_check_left_on_or_commented_out_is_silent` | `true` and a commented-out `false` stay silent |
| `test_electron_builder_plain_http_publish_url_fires_high` | a plain-HTTP `publish` url |
| `test_electron_builder_publish_list_and_yaml_url` | a publish list and the YAML form |
| `test_https_and_loopback_feeds_are_silent` | HTTPS and loopback hosts stay silent |
| `test_url_outside_publish_in_package_json_is_not_a_feed` | `homepage` and `repository.url` are not feeds |
| `test_autoupdater_allow_downgrade_in_main_process` | the code form fires, a comment does not |
| `test_tauri_insecure_transport_and_http_endpoint` / `test_tauri_http_endpoint_without_the_flag_is_medium` | the flag reports once and high; an http endpoint alone is medium |
| `test_tauri_endpoints_outside_the_updater_are_silent` | an `endpoints` key elsewhere is not an update feed |
| `test_tauri_toml_and_json5` | the TOML and JSON5 forms |
| `test_tauri_https_loopback_and_false_are_silent` | the benign Tauri neighbours |
| `test_sparkle_plain_http_feed_fires_and_https_is_silent` | the `Info.plist` feed both ways |
| `test_pragma_silences_the_file_in_each_comment_dialect` | the pragma in YAML and JSON5 |
| `test_pragma_quoted_in_a_string_does_not_silence` | a pragma inside a string does not count |
| `test_fixture_and_test_paths_are_skipped` | a fixture path is skipped, the same file at a product path fires |
| `test_a_host_that_only_looks_local_still_fires` / `test_every_loopback_form_is_silent` | userinfo, suffix and templated-port spoofs fire, every real loopback form (templated ports included) is silent |
| `test_a_loopback_host_cut_by_a_capture_delimiter_still_fires` / `test_a_bare_yaml_value_that_runs_on_past_the_host_still_fires` | every character a URL capture stops at, and a YAML value that runs on or folds, cannot ride the loopback skip |
| `test_every_way_a_loopback_value_ends_is_silent` / `test_a_flow_mapping_feed_is_reported_without_its_closing_brace` | each real way a loopback value ends stays silent; a flow mapping's `}` is not part of the reported url |
| `test_an_anchored_publish_block_ends_at_its_sibling` / `test_yaml_is_read_for_publish_only` | an anchored `publish` block closes at its sibling; YAML is scoped to `publish` only |
| `test_yaml_url_outside_publish_is_not_a_feed` / `test_every_yaml_publish_shape_fires` | the YAML scope in both directions |
| `test_publish_in_json5_and_toml_is_scoped_too` / `test_app_update_yml_is_the_feed_itself` | the other formats, and the file that has no `publish` key |
| `test_downgrade_false_and_publish_without_a_url_are_silent` / `test_allow_downgrade_needs_the_electron_updater_in_the_file` | benign neighbours of the downgrade rule |
| `test_yaml_capitalised_boolean_and_flow_mapping_fire` / `test_a_bom_does_not_hide_the_feed_and_the_line_is_the_feed_line` | `False`, a flow mapping, a BOM and a trailing comma hide nothing |
| `test_docs_that_quote_the_settings_are_never_read` | markdown is never read |
| `test_applies_only_to_desktop_updater_stacks` | the feature gate |

## Known bypasses

An updater set up in code (the Go and Rust self-update libraries, Squirrel, a hand-rolled updater)
is not read. A feed built from a variable (`url: ${UPDATE_HOST}`) is not judged unless the literal
`http://` is in the file.

## What this guard does NOT prove

That an updater is safe. Silence does not mean the payload is signed: "no public key pinned" is not
judged (Tauri refuses to start the updater without a key, and Sparkle's key check lives in the built
app, not in `Info.plist`), and a signed feed can still be served from a compromised account.

# Citations

[1] agentsec checklist item `8-updater-integrity-disabled` (§8)
[2] OWASP:A08 software and data integrity failures; CWE-494, CWE-319
[3] CVE-2024-39698, GHSA-9jxc-qjr9-vjxq (electron-updater signature validation bypass)
[4] SNYK-JS-ELECTRONUPDATER-561421 (electron-updater signing bypass, 2020)
[5] tauri-plugin-updater `config.rs` (`validate_endpoints`): https://github.com/tauri-apps/plugins-workspace/blob/v2/plugins/updater/src/config.rs
