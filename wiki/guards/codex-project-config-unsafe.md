---
type: Guard
title: "codex-project-config-unsafe"
description: "A committed Codex project config turns off the sandbox or the approvals, widens the writable roots, or starts an MCP server from inline code."
timestamp: "2026-12-24T00:00:00Z"
guard_id: "codex-project-config-unsafe"
checklist_section: ["4"]
standards: ["OWASP-LLM:LLM06", "OWASP-ASI:ASI02", "CWE-250"]
---

# Committed Codex project config disables the sandbox or approvals, or runs a shell

---

## The threat

OpenAI's Codex CLI reads a project-scoped `.codex/config.toml` for a trusted project. A config
committed to a repository therefore sets policy for every contributor who runs Codex in it. Two
settings bound what the agent can do on its own: the sandbox (`sandbox_mode`: `read-only`,
`workspace-write`, `danger-full-access`; or the newer `default_permissions`: `:read-only`,
`:workspace`, `:danger-full-access`) and `approval_policy` (`on-request`, `on-failure`, `never`).
With the sandbox off and `never` together, every command, edit and MCP call a prompt-injected
agent makes runs with the contributor's full rights and nobody is asked. One injected instruction in
a README, an issue or a tool result is enough.

The same file can also start processes of its own: an `[mcp_servers.<name>]` entry runs its
`command` when Codex launches. Committed to a repo, an inline-code command runs on every
contributor's machine.

**What Codex takes from a project config.** Codex's loader drops a fixed set of keys from a
project-local config, `PROJECT_LOCAL_CONFIG_DENYLIST` in `codex-rs/config/src/loader/mod.rs`
("Project-local config comes from repository contents, so it should not get to choose where a
user's credentials are sent or which local commands are run"), and warns "Ignored unsupported
project-local config keys". `notify`, `profile` and `profiles` are on that list, so a committed
`notify` command or `[profiles.<name>]` table never takes effect and this guard does not read them.
`sandbox_mode`, `default_permissions`, `approval_policy`, `sandbox_workspace_write` and
`mcp_servers` are not on it. Agent role files (`.codex/agents/*.toml`) are not read either: a role
"may customize the child or reduce its capabilities, but never replace the parent session's
authority" (`codex-rs/core/src/agent/role.rs`).

Mined from affaan-m/agentshield's Codex rules. A GitHub code search finds `sandbox_mode` in about
2,200 committed `.codex/config.toml` files.

## Why it's often introduced

A maintainer relaxes the sandbox once to stop a run of prompts, finds the agent faster, and commits
the file so the team gets the same experience. The project file feels like personal tooling, not
something that sets policy for whoever clones the repo.

## Detection design

1. `applies()` returns `True`: a file-presence check, silent in a repo with no `.codex/config.toml`.
2. Reads `.codex/config.toml` at any depth, parsed with `tomllib`. A file that does not parse is
   skipped. Paths under `is_nonproduct_path` (tests, fixtures, archives) are not reported.
3. Only the top-level keys are checked, the ones Codex applies from a project config.
   `sandbox_mode` and `default_permissions` both name the sandbox; `sandbox_mode` wins if both are
   set.
4. Rules:
   - **`unrestricted-agent`** (CRITICAL): the sandbox off (`danger-full-access` /
     `:danger-full-access`) and `approval_policy = "never"`.
   - **`sandbox-disabled`** (HIGH): the sandbox off with approvals still on.
   - **`approvals-disabled`** (MEDIUM): `never` under a writable sandbox (`workspace-write`,
     `:workspace` or unset).
   - **`writable-roots-broad`** (HIGH): `[sandbox_workspace_write].writable_roots` names the
     filesystem root, the home directory (`~`, `$HOME`) or a system directory (`/etc`, `/usr`,
     `/root`, `C:\`).
   - **`mcp-server-shell`** (HIGH): an MCP server whose `command` is a shell with `-c` / `/c`, or an
     interpreter with an inline-code flag (`python -c`, `node -e` / `--eval` / `-p`, `ruby -e`,
     `perl -e`, `bun -e`, `deno eval`) in its `args`.
5. The finding anchors on the key's own line: a top-level key is looked up before the first table
   header, and a table key inside its own `[table]` block. Lines inside a multi-line string
   (`"""..."""`, `'''...'''`) are skipped, so a key named in a string value is never the anchor. The
   pragma `# security: allow-codex-project-config` works on that line or the line above it.

## When NOT to flag

- `approval_policy = "never"` under a read-only sandbox (`read-only` / `:read-only`). That sandbox
  blocks writes and the network, so unprompted reads are all that is left. The usual CI review
  profile.
- `notify`, `profile` and `[profiles.<name>]`: Codex ignores them in a project config.
- `.codex/agents/*.toml` role files: a role cannot raise the session's authority.
- A key that appears only in a comment or inside a string value.
- MCP servers started from a binary, `npx`, or an interpreter running a script or module
  (`python3 -m my_server`).
- `writable_roots` entries scoped to a project folder or `/tmp`.
- Any TOML file that is not a Codex project config (`config.toml` at the root, `docs/codex/...`).
- The user's own `~/.codex/config.toml`, which is never in the repo and is the right place for a
  personal relaxation.

## Tests

`tests/guards/test_codex_project_config_unsafe.py` (29 cases): each rule fires on its planted
violation, `default_permissions = ":danger-full-access"` included; the ignored keys (`notify`,
`profile`, `[profiles.*]`), a role file and `:read-only` stay silent; inline interpreter code in an
MCP server fires and a script or module does not; a key inside a multi-line string is not the
anchor, and the pragma on the real line suppresses; other TOML files are not read; the pragma works
on the line and the line above; invalid TOML is skipped. The canary plants a `.codex/config.toml`
with both keys off.

Calibration over 64 committed configs from a code search, top-level keys only: 18 files fire
(8 `unrestricted-agent`, 1 `sandbox-disabled`, 9 `approvals-disabled`, 1 `mcp-server-shell`). Every
finding was read; each is the setting the rule names, set at the top level of the project config.

## Known bypasses

- The same settings passed on the command line (`codex --dangerously-bypass-approvals-and-sandbox`,
  `-s danger-full-access`) inside a committed script or workflow. The headless-agent guard covers
  the workflow case; a plain shell script is not read.
- A named permission profile under `[permissions.<name>]` that grants full access and is selected
  with `default_permissions = "<name>"`: only the built-in `:danger-full-access` name is read.
- Codex config keys renamed or added after this guard was written, and changes to the denylist.

## What this guard does NOT prove

That Codex is used in the repo, that the project is marked trusted on any contributor's machine
(Codex applies the project config only then), or that the relaxed setting is reachable by an
attacker. It proves that the committed file asks for the setting.

# Citations

- OpenAI Codex CLI configuration reference: `sandbox_mode`, `default_permissions`,
  `approval_policy`, `sandbox_workspace_write.writable_roots`, `mcp_servers`.
- openai/codex source: `codex-rs/config/src/loader/mod.rs` (`PROJECT_LOCAL_CONFIG_DENYLIST`),
  `codex-rs/core/src/agent/role.rs`, `codex-rs/protocol/src/models.rs` (built-in permission
  profile names).
- affaan-m/agentshield, `src/rules/codex.ts` (codex-danger-full-access, codex-approval-never,
  codex-writable-roots-broad).
- OWASP Top 10 for LLM Applications 2025, LLM06 Excessive Agency.
- CWE-250, Execution with Unnecessary Privileges.
