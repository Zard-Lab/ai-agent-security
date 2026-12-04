---
type: Guard
title: "sensitive-artifact-committed"
description: "Flags a credential-bearing artifact (Terraform state, VPN client config, kubeconfig with literal credentials, HAR capture) committed to the repo."
timestamp: "2026-12-03T00:00:00Z"
guard_id: "sensitive-artifact-committed"
checklist_section: ["8"]
standards: ["OWASP:A02", "CWE-312", "CWE-798", "CWE-538"]
---

# Credential-bearing artifact committed to the repo

_Author, 2026-12-03_

---

## The threat

Some files are not source code. They are the output of a tool run on a developer machine, and they carry live credentials by construction. Once one is committed, every contributor, CI log, fork and scraped mirror can read it, and git history keeps it after the file is deleted. Four kinds are common enough to check by content:

| Rule | Artifact | Why it leaks |
|---|---|---|
| `terraform-state-committed` | `terraform.tfstate`, `*.tfstate`, `*.tfstate.backup` | State stores every attribute of every managed resource in plaintext: database passwords, private keys, access keys, outputs (CWE-312). |
| `vpn-client-config-committed` | OpenVPN profile, WireGuard config | A literal WireGuard private key, or an OpenVPN `<auth-user-pass>` block with the username and password inline, lets the reader connect as that user (CWE-798). |
| `kubeconfig-credentials-committed` | `kubeconfig`, `*.kubeconfig`, `.kube/config` | A literal `token`, `client-key-data` or `password` in a user entry lets the reader act as that cluster user (CWE-798). |
| `har-capture-committed` | `*.har` | A browser network recording saves `Authorization`, `Cookie` and `Set-Cookie` headers and form-posted passwords verbatim, usually from a live session (CWE-538). |

All findings carry OWASP A02 (Cryptographic Failures).

## Why this guard has no stack gate

These are file checks by nature. A committed state file or capture is a leak on any stack, so `applies()` returns True for every repo and the guard reads files by name and content.

## What already covers part of this

An inline PEM private key inside an OpenVPN `<key>` block is a complete PEM header, which `hardcoded-private-key-in-source` already reports as critical in any file type. This guard does not report it a second time. `credential-file-path-reference` and `env-file-not-gitignored` look at a different surface (a path named in code, an `.env` file) and do not parse any of these four artifacts. `.pcf` / `.mobileconfig` VPN profiles, OpenVPN `tls-auth`/`tls-crypt` static keys, notebooks and directory exports are left out because they could not be made precise.

## Detection design

1. `applies()` is True on every repo.
2. `run()` walks the repo once (`walk_files`, which skips vendored and build directories and `.gitignore`-matched paths), then selects by lowercased file name, so `TERRAFORM.TFSTATE` and `NET.HAR` are seen. It reads the scanned working tree, not the git index: "committed" here means present in the tree and not gitignored (see Known limits for what that misses). Selection is by name; the verdict is always from content.
3. Reads go through the shared `read()` helper. Each file has a size cap checked with `stat` first: 8 MiB for state and HAR, 256 KiB for VPN configs, 1 MiB for kubeconfig. A file over its cap is skipped whole, never partially parsed. JSON is parsed with the stdlib and any failure (invalid text, a leading BOM is stripped, deep nesting, an oversized integer) is a silent skip. Line scans use string operations only, no regular expressions, so there is no backtracking surface.
4. **Terraform state.** The file must parse as a JSON object with a string `terraform_version` and at least one of `serial`, `lineage`, `resources`, `modules`. It fires when `resources` or `outputs` is non-empty (also the pre-0.12 `modules[].resources` / `modules[].outputs` shape). Severity high. Paths with a `.terraform` directory segment (the provider and backend cache) are skipped.
5. **VPN.** WireGuard: a `[Interface]` section whose `PrivateKey` is a 44-character base64 value ending in `=` with at least 8 distinct characters (high). OpenVPN: an `<auth-user-pass>` block with a username line and a real password line (medium); a `.conf` file must also read as OpenVPN (two or more OpenVPN directives). `auth-user-pass <file>` is a path reference and stays silent.
6. **kubeconfig.** The text must contain `kind: Config`. Inside the top-level `users:` section, a `token` (8+ characters), `client-key-data` (base64, 32+ characters) or `password` (3+ characters) with a real literal fires (high). `exec:` and `auth-provider` blocks, `client-key` / `tokenFile` path references, `${ENV}` and `{{template}}` values, and `REDACTED` / `DATA+OMITTED` never match.
7. **HAR.** `log.entries[]` request and response headers named `Authorization`, `Cookie`, `Set-Cookie`, the `cookies` arrays, and request `postData` (`params`, a form-encoded `text`, or a top-level JSON `text`) with password or token field names, each with a non-placeholder value (medium). The `Authorization` scheme word is stripped before the value is judged; `Set-Cookie` attributes (`Path`, `Expires`) are ignored; entries are capped.
8. Placeholder filter, shared by every rule: empty, a whole-value word (`password`, `changeme`, `redacted`, ...), a fragment (`${`, `{{`, `<...>`, `xxxx`, `****`, `example`, `your_`) or a single repeated character is not a secret.
9. `is_nonproduct_path()` (tests, fixtures, examples) and the repo's opt-in `archive_paths` drop the finding at its anchor. Findings are anchored at the artifact path, line 1.
10. Rules emitted, each with its own standards: `sensitive-artifact-committed/terraform-state-committed` (high; OWASP:A02, CWE-312), `.../vpn-client-config-committed` (high for a WireGuard key, medium for OpenVPN inline credentials; OWASP:A02, CWE-798), `.../kubeconfig-credentials-committed` (high; OWASP:A02, CWE-798), `.../har-capture-committed` (medium; OWASP:A02, CWE-538).

A finding never prints a secret. It names the artifact, the field kind (`token`, `Authorization header`, `postData password field`) and a count.

## Opt-out

There is no in-file pragma. JSON (state, HAR) has no comment syntax, and for the text formats the marker would sit inside the very file being judged for carrying a secret, so whoever could commit the credential could commit its own opt-out. The owner-side opt-outs apply: an entry in the exceptions/baseline file (`agentsec-exceptions.json`), or the path in `.agentsec/config.json` (`nonproduct_paths` demotes, `archive_paths` drops). Because there is no pragma pass, the non-product skip cannot void a user's own opt-out.

## When NOT to flag

An empty state skeleton (no resources, no outputs), the `.terraform/` cache, a kubeconfig that authenticates through `exec:` or `auth-provider`, a VPN config with `<PRIVATE_KEY>` or `YOUR_PRIVATE_KEY`, a HAR whose auth headers are redacted, and any of these under `tests/`, `fixtures/` or `examples/`.

## Known limits

- A state or HAR over 8 MiB is not examined (a miss, not a skip with a report). Large real states exist; raise the cap if that matters on your repos.
- A file renamed away from the recognised names (a state saved as `prod.json`) is invisible: selection is by name.
- A kubeconfig is read line by line, not with a YAML parser, so an unusual layout (flow-style `users: [{...}]`, a multi-line block-scalar token) can be missed. A miss, never a crash.
- A HAR cookie shorter than 8 characters is treated as not a session credential.
- The guard reads the working tree and honours `.gitignore`; it does not read the git index or history (the guard sandbox has no `git` subprocess). So a file that was committed and later added to `.gitignore` is still tracked and still leaks, but this guard does not see it, and an untracked file that is not gitignored is reported even though it was never committed. To list what is actually tracked, run `git ls-files ':(icase)*.tfstate' ':(icase)*.tfstate.backup' ':(icase)*.har' ':(icase)*.ovpn' ':(icase)*.conf' ':(icase)*kubeconfig*' ':(icase).kube/config' ':(icase)**/.kube/config'` (case-insensitive, like the guard; the `*.conf` pattern also lists ordinary config files, so check each one for an OpenVPN or WireGuard body). The gitleaks runner, when installed and not skipped by `--guards-only`, scans git history, but only for the secret values its own rules recognise, not for these file kinds.
- A file deleted in a later commit is still in history and is not seen either.

## Tests

`tests/guards/test_sensitive_artifact_committed.py` covers, per rule, both directions:

| Test | What it checks |
|---|---|
| `test_state_fires` | State by name and nesting (uppercase, backup, workspace directory) fires high. |
| `test_state_outputs_only_fires`, `test_state_v3_modules_fires` | Outputs-only and pre-0.12 state still fire. |
| `test_state_crlf_bom_and_tabs_still_fires` | CRLF, tab indentation and a BOM do not evade it. |
| `test_state_empty_skeleton_silent`, `test_state_provider_cache_dir_silent` | An empty skeleton and `.terraform/` stay silent. |
| `test_state_fixture_path_silent_but_real_path_fires`, `test_state_archive_segment_silent` | Fixtures and opted-in archive trees are skipped; a real path still fires. |
| `test_state_malformed_silent`, `test_state_oversized_silent_not_raising` | Invalid, deeply nested, huge-integer and oversized input never raise. |
| `test_wireguard_private_key_fires`, `test_wireguard_crlf_tabs_uppercase_ext` | A real WireGuard key fires, with CRLF, tabs and uppercase names. |
| `test_wireguard_placeholders_silent`, `test_wireguard_key_outside_interface_silent` | Placeholders and a key outside `[Interface]` stay silent. |
| `test_openvpn_inline_auth_user_pass_fires_medium`, `test_openvpn_non_inline_or_placeholder_silent` | Inline credentials fire; path references and placeholders do not. |
| `test_openvpn_inline_key_left_to_pem_guard` | An inline PEM key is deliberately left to `hardcoded-private-key-in-source`. |
| `test_kube_token_fires`, `test_kube_client_key_data_and_password_fire`, `test_kube_crlf_tabs_and_quotes_fire` | Literal credentials fire across names and line endings. |
| `test_kube_non_literal_credentials_silent` | `exec:`, `auth-provider`, env references, redactions and path references stay silent. |
| `test_har_authorization_fires_medium`, `test_har_cookie_setcookie_uppercase_name_and_ext`, `test_har_post_data_password_params_and_text`, `test_har_cookie_array_fires` | Auth headers, cookies and posted secrets fire medium. |
| `test_har_redacted_or_irrelevant_headers_silent`, `test_har_post_data_placeholder_silent`, `test_har_malformed_silent`, `test_har_oversized_silent` | Redacted, irrelevant, malformed and oversized captures stay silent. |
| `test_no_finding_ever_carries_a_secret_value` | No secret value appears in any finding text. |
| `test_canary_plant_fires_every_rule` | The canary plant fires all four rules. |

# Examples

```
terraform.tfstate:1  high    terraform-state-committed   'terraform.tfstate' is Terraform state holding 4 resources and 2 outputs ...
vpn/wg0.conf:1       high    vpn-client-config-committed 'wg0.conf' is a VPN client config containing a WireGuard `[Interface]` section with a literal private key ...
deploy/prod.kubeconfig:1 high kubeconfig-credentials-committed ... literal credentials in a user entry (token) ...
capture/login.har:1  medium  har-capture-committed       ... records 3 values in Authorization header ...
```

# Citations

[1] agentsec checklist item `8-sensitive-artifact-committed` (section 8)
[2] OWASP:A02 Cryptographic Failures
[3] CWE-312 Cleartext Storage of Sensitive Information
[4] CWE-798 Use of Hard-coded Credentials
[5] CWE-538 Insertion of Sensitive Information into Externally-Accessible File or Directory
