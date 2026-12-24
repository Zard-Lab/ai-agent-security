---
type: Guard
title: "tauri-capability-overgrant"
description: "A Tauri v2 app's capabilities hand its webview a shell, every file, every host or a remote origin without limit."
timestamp: "2026-12-23T00:00:00Z"
guard_id: "tauri-capability-overgrant"
checklist_section: ["6a"]
standards: ["OWASP:A05", "CWE-250"]
---

# A Tauri app grants its webview a system power with no limit

## The threat

A Tauri app's interface is a web page running in a webview. What that page may do on the user's
machine is decided by capability files: each one lists permissions, and a scoped permission carries
an `allow` list naming the programs, paths or URLs it covers. When that scope is unlimited, a single
script injected into the page reaches the machine with it. The script can come from an XSS, a
compromised npm dependency, or model output the app renders as HTML, which is common in AI desktop
clients.

The grants that matter are a shell or interpreter that runs any arguments (any code), a file scope
of `**` or `$HOME/**` (`~/.ssh`, browser profiles, other apps' data), an HTTP scope of any host
(calls to internal addresses from the user's machine, outside the browser's CORS), and a capability
handed to a remote website through `remote.urls`. A strict Content-Security-Policy is the layer
that keeps a script out of the page in the first place, so the guard pairs a weak CSP with these
grants. The findings carry OWASP A05 (security misconfiguration) and CWE-250 (execution with
unnecessary privileges).

## Why it's often introduced

Scopes are tedious to write, so a developer starts with `"args": true` or `"path": "**"` to get a
feature working and ships it. Note-taking and file-manager apps want "any file the user picks" and
reach for `**` rather than a dialog-granted scope. Tauri's templates ship `"csp": null`, and more
than half of real apps keep it.

## Detection design

1. `applies()`: the profile has the `tauri` feature (a `tauri.conf.json`, `tauri.conf.json5` or
   `Tauri.toml`).
2. Files: every `.json`, `.json5` or `.toml` directly inside a folder named `capabilities`, the
   capability objects inline in `app.security.capabilities`, and the config files. A capability file
   may hold one capability, a list, or `{"capabilities": [...]}`. When the config lists capability
   identifiers, only those are read, since Tauri then enables only those. A test or fixture path is
   skipped. A file that does not parse yields nothing.
3. Rules, each read from a permission object's `allow` scope:
   - `shell-any-command` (high): `shell:allow-execute`, `shell:allow-spawn` or
     `shell:allow-stdin-write` running a shell or interpreter (`sh`, `bash`, `cmd`, `powershell`,
     `python`, `node`, `osascript`, ...) with `"args": true` or an argument `validator`.
   - `shell-any-args` (medium): the same for any other program or a sidecar.
   - `fs-any-path` (high when the capability holds an `fs:` permission that writes, removes, renames,
     creates or copies; medium otherwise. An `fs:scope` entry is not a write: it sets where the other
     permissions reach and grants no verb of its own): a path of `**`, `/**`, `$HOME/**`, a drive
     root, each optionally with `/*`.
   - `http-any-host` (medium): a URL whose whole host is `*` or `**`, any scheme, any port.
   - `remote-origin-ipc` (high when the same capability grants one of the powers above, medium
     otherwise): a capability with `remote.urls`.
   - `asset-protocol-any-file` (low): `app.security.assetProtocol` enabled with a `**` scope.
     Media players and file managers do this on purpose.
   - `weak-csp-with-system-access` (medium, at the config): the CSP is missing, or its `script-src`
     (else `default-src`) allows `'unsafe-inline'` or `'unsafe-eval'`, and one of the rules above
     fired for the same app. `'wasm-unsafe-eval'` is not weak. A weak CSP alone is not reported.
4. Not flagged: a bare permission name. `shell:allow-execute` with no scope runs nothing: the shell
   plugin's `scope.rs` returns `NotFound` for a command that is not configured. Fixed arguments,
   named hosts, `*.example.com` subdomains and app folders (`$APPDATA/**`) are silent too.
5. Opt-out, as a comment anywhere in the file: `// security: allow-tauri-capability-overgrant`
   (JSON5) or `# security: allow-tauri-capability-overgrant` (TOML), read through `pragma_present`.
   In the app config it silences everything anchored there, the inline capabilities included.
   A JSON5 pragma counts only as a comment. A plain `.json` has no comments, so the text is matched
   raw there. The reach is the whole file, pinned in
   `tests/test_pragma_anchoring.py::_FILE_SCOPED_PRAGMA`.
6. The Tauri version floor lives in `dependency-version-floor`, not here: Tauri 2.0.0 to 2.11.0 in a
   `Cargo.lock` is flagged medium for CVE-2026-42184; 1.x is not affected.

## Real-world check

89 public Tauri apps with AI, LLM, MCP or `tauri-app` topics (80 on v2, 76 with capability files),
read on 2026-12-12. 25 had a finding:

| Rule | Apps |
|---|---|
| `weak-csp-with-system-access` | 18 |
| `asset-protocol-any-file` (low) | 15 |
| `http-any-host` | 9 |
| `fs-any-path` | 6 |
| `shell-any-args` | 2 |
| `shell-any-command` | 1 |
| `remote-origin-ipc` | 1 |

The one `shell-any-command` is an agent workspace app that lets the page run `bash`, `sh`, `cmd`
and `powershell` with any arguments. The `fs-any-path` apps are note-taking and dataset tools scoped
to `**` with write permissions. The 4 apps that grant a bare `shell:allow-execute` with no scope are
silent, as intended.

## When NOT to flag

An editor that must open any file the user picks can scope it at run time instead (a file dialog
plus the persisted-scope plugin) and keep the static scope narrow. A developer build that needs a
shell should not ship that capability in release. Record a reviewed exception with the pragma
comment and a reason next to it.

## Tests

| Test | What it checks |
|---|---|
| `test_a_shell_or_interpreter_with_any_arguments_is_high` | seven shells and interpreters, paths and `.exe` included |
| `test_an_argument_validator_counts_as_any_arguments` | `["-c", {"validator": ...}]` is any code |
| `test_another_program_or_a_sidecar_with_any_arguments_is_medium` | a fixed program or sidecar with free arguments |
| `test_a_bare_shell_permission_and_fixed_arguments_are_silent` | the bare permission, `shell:allow-open`, fixed and `false` arguments, even with no CSP |
| `test_an_fs_scope_of_any_path_fires_high_when_it_can_write` / `test_a_read_only_any_path_scope_is_medium_and_app_folders_are_silent` | the path forms, both severities, app folders silent |
| `test_an_http_scope_of_any_host_is_medium` / `test_named_hosts_and_subdomain_wildcards_are_silent` | both directions on the host |
| `test_a_remote_origin_is_high_with_a_system_power_and_medium_without` | both severities |
| `test_a_weak_csp_is_reported_only_beside_a_system_power` / `test_a_strict_csp_with_wasm_eval_is_not_weak` | missing, inline and eval CSPs, only with a power; `wasm-unsafe-eval` is fine |
| `test_the_asset_protocol_any_file_is_low_and_counts_toward_a_weak_csp` | low alone, and an app folder scope is silent |
| `test_only_the_capabilities_the_config_names_are_read` / `test_an_inline_capability_in_the_config_is_read` | the config's capability list both ways |
| `test_list_and_named_list_capability_files_and_toml` | the three file shapes, TOML and JSON5 |
| `test_the_pragma_silences_the_file_and_a_quoted_one_does_not` | the pragma in JSON5 and TOML; one inside a string does not count |
| `test_the_pragma_in_the_config_silences_its_inline_capabilities` | the config's pragma covers its inline capabilities, JSON5 and `Tauri.toml`, and they fire without it |
| `test_an_fs_scope_entry_grants_no_write_of_its_own` | read + `fs:scope $HOME/**` is medium, write + the same scope is high |
| `test_fixture_paths_are_skipped_and_the_same_file_elsewhere_fires` / `test_a_json_file_outside_a_capabilities_folder_is_not_read` | scope of what is read |
| `test_malformed_files_raise_nothing` | broken and odd-typed files |
| `test_applies_only_to_tauri` | the feature gate |

## Known bypasses

Tauri v1's `allowlist` is not read. Capabilities built in Rust code (`app.add_capability(...)`) and
capability files outside a folder named `capabilities` are not read. A scope that is broad without
being `**` (`$HOME/*/**`, `/Users/**`) and a URL like `https://*.*` are not flagged. Only a
permission object's `allow` list is read, so a bare fs permission whose name carries its own
directory scope (the fs plugin's per-directory `...-recursive` sets, such as one for the home
directory) is not flagged either; those names were not verified against the plugin. A custom Tauri
command (`#[tauri::command]`) that runs a shell or reads a path itself is outside the capability
system and not seen. A JSON5 file with unquoted keys or single quotes is skipped.

## What this guard does NOT prove

That the page is safe. It reads what the capabilities grant, not whether script can reach the page,
and a narrow capability can still be abused through a custom command.

# Citations

[1] agentsec checklist item `6a-tauri-capability-overgrant` (§6a)
[2] OWASP:A05 security misconfiguration; CWE-250 execution with unnecessary privileges
[3] Tauri v2 capabilities: https://v2.tauri.app/security/capabilities/
[4] tauri-plugin-shell `scope.rs`, command lookup returning `NotFound`: https://github.com/tauri-apps/plugins-workspace/blob/v2/plugins/shell/src/scope.rs
[5] CVE-2026-42184, GHSA-7gmj-67g7-phm9: https://github.com/advisories/GHSA-7gmj-67g7-phm9
