---
type: Guard
title: "runner-writable-control-plane"
description: "An agent runner can write a control-plane path on the host."
timestamp: "2026-12-25T12:00:00+00:00"
guard_id: "runner-writable-control-plane"
checklist_section: ["4"]
standards: ["CWE-250", "OWASP-LLM:LLM06"]
---

# An agent runner can write a control-plane path on the host

_Author: Dean, 2026-12-21. Rule RT004 of the agent runtime posture set proposed by Søren Isaksen,
ITMC Ltd, on #1195._

---

## The threat

An agent runner is a container that executes code it did not ship: a coding agent's tool calls, a
repository's build and test commands, scripts that arrive in a pull request. RT003
(`runner-credential-file-mount`) covers what that code can read. This rule covers what it can
**change** that something outside the run trusts later:

- the operator's own agent configuration (`~/.claude`, `~/.codex`, `.mcp.json`, `CLAUDE.md`,
  `AGENTS.md`): the next session on the host loads its hooks, MCP servers, permission rules and
  instructions;
- CI and VCS control (`.github/workflows`, `.gitlab-ci.yml`, `.git/hooks`, `.git/config`): a workflow
  runs in CI with the repository's secrets once committed, and a git hook runs on the host at the next
  git command;
- a directory on the host's PATH (`/usr/local/bin`, `~/.local/bin`) or a shell startup file
  (`~/.bashrc`): the host runs what was planted the next time;
- a host user's SSH login (`~/.ssh`, `~/.ssh/authorized_keys`): a public key the runner adds lets
  whoever holds the private half log into the host as that user. Two files in `~/.ssh` run commands
  on the host too: `config` (a `ProxyCommand` or `LocalCommand` runs at the user's next ssh) and
  `rc` (sshd runs it at the user's next SSH login);
- a host user's git configuration (`~/.gitconfig`, `~/.config/git`, `~/.config/git/config`): a
  `core.fsmonitor` or `core.hooksPath` set there runs on the host at the user's next git command, in
  any repository.

A prompt injection in an issue, or a malicious PR, does not need to escape the container: it writes
one of those files and waits. CWE-250 (Execution with Unnecessary Privileges), OWASP-LLM:LLM06
(Excessive Agency).

## Why this guard fits the stack

Running Claude Code or Codex in a container is now common, and the quick way to authenticate it is to
share the operator's own config directory:

```yaml
services:
  agent:
    build: .                            # Dockerfile is FROM an agent-runner image
    working_dir: /workspace
    volumes:
      - .:/workspace                    # its checkout: fine, a coding runner writes it
      - ${HOME}/.claude:/root/.claude   # the host's own Claude Code config, writable
      - ${HOME}/.codex:/root/.codex
```

In a sample of 137 public compose files that mention `.claude`, `.codex` or `CLAUDE.md` (GitHub code
search, 2026-12-21), 12 services in 11 repositories mount a host control-plane path writable, most of
them `${HOME}/.claude` or `${HOME}/.codex`. No other guard reads these paths:
`compose-sensitive-host-mount` covers credential directories (`.ssh`, `.aws` ...) and
`compose-writable-host-root-mount` covers `/etc`, `/root` and the container store.

## Scope

| Host path of a writable bind mount | On an agent runner | On any service |
|---|---|---|
| `/root/...` (short syntax) | `compose-writable-host-root-mount` | the same |
| A credential (`~/.claude/.credentials.json`, a whole home directory, `~/.config`) | `runner-credential-file-mount` (RT003) | `compose-sensitive-host-mount` for `/home/<user>` |
| Agent config, CI/VCS control, a PATH directory, a shell startup file, git config | **this guard** | nothing |
| An SSH login (`~/.ssh`, `~/.ssh/authorized_keys`, `~/.ssh/config`, `~/.ssh/rc`) | RT003 or `compose-sensitive-host-mount` (the read) **and this guard** (the write) | `compose-sensitive-host-mount` for `/home/<user>/.ssh` |
| Inside the runner's workspace (`./.github` beside `.:/workspace`) | nothing (Marconi's exclusion) | nothing |
| A named volume, or any container path | nothing | nothing |

One mount never carries two rule ids, with two exceptions. The first is an SSH login path (#1287 review). RT003 and
`compose-sensitive-host-mount` report `.ssh` as a credential the runner can READ (CWE-522, CWE-200);
this guard reports a login it can WRITE (CWE-250). Those are different claims with different fixes
(`:ro` answers this one, not theirs), so the line carries both ids, and their pragmas do not silence
this one. `compose-writable-host-root-mount` already reports the write, so `/root/.ssh` stays its alone.
Git config has no such overlap: RT003 does not read `.gitconfig` or `.config/git` as a credential
(a credential helper's store, `.git-credentials`, is RT003's and stays so).
The second is an agent login store (`~/.claude`, `~/.claude.json`, `~/.codex`, `~/.gemini`) mounted
at its root or at a config file inside it, since RT003 reads these as login stores (#1284/#1285
review): RT003 reports the login the runner can READ, this guard the hooks, MCP servers and permissions
it can WRITE, so both ids fire and RT003's pragma does not silence this one. A credential file inside a
store (`~/.claude/.credentials.json`) plants nothing that runs, so it stays RT003's alone.

## Detection design

1. `applies()`: `"docker" in profile.features`. Scans `iter_compose_files`, skipping
   `is_dev_compose_file` files, as every compose guard does.
2. Per service, the runner marker `compose_service_runs_untrusted_code(body, compose_file=...,
   root=...)` decides whether it is a runner; its reason is quoted in every finding. A service it does
   not prove but `compose_service_probably_runs_untrusted_code(body, provider_key_counts=False)` flags
   is the probable tier (step 7).
3. `compose_service_mounts` reads `volumes:` (short, long and flow syntax). Only a WRITABLE
   `kind == "bind"` counts: `:ro`, `:ro,z`, `:readonly` and `read_only: true` are the fix this rule
   asks for, so they are silent. A leading `${VAR:-default}` is read as its default.
4. **Only the host path is classified** (`_host_control_plane`):
   - agent configuration: a `.claude`, `.codex`, `.cursor` or `.gemini` component (anything inside
     one counts), or a file named `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`,
     `.mcp.json`, `.claude.json`;
   - CI and VCS control: `.github` (whole, `workflows/`, `actions/`), `.gitlab-ci.yml`, `.git`
     (whole, `hooks/`, `config`);
   - absolute PATH directories `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin`,
     `/usr/local/sbin`, `/opt/homebrew/bin` and anything under them, plus `/usr`, `/usr/local`,
     `/opt/homebrew` exactly;
   - under a home directory (`~`, `$HOME`, `${HOME}`, `/home/<user>`, `/Users/<user>`): `bin`,
     `.local/bin`, `.cargo/bin`, `go/bin` and anything under them, `.local` and `.cargo` exactly, and
     the shell startup files `.bashrc`, `.bash_profile`, `.profile`, `.zshrc`, `.zprofile`;
   - also under a home directory, exactly: the SSH login (`.ssh`, `.ssh/authorized_keys`,
     `.ssh/authorized_keys2`, sshd's default `AuthorizedKeysFile`, and the two files that run a
     command, `.ssh/config` and `.ssh/rc`) and git's global config
     (`.gitconfig`, `.config/git`, `.config/git/config`). Home-scoped, because sshd and git read them
     from there: a repo's own `./.gitconfig` or `./fixtures/authorized_keys` is not loaded by anything.
5. **The workspace exclusion** (Marconi, #1195: "a coding runner is meant to write its own checkout;
   the rule is about the control plane around it"). **Invariant: the exclusion only excuses what is
   provably inside the scanned repo** (`_repo_path`). Host paths resolve from the compose file's
   directory. An absolute, home or drive path, `$PWD` followed by anything (the shell's directory may
   be the compose file's or the repo's), a variable after the path's start (`./${UP:-..}`, which can
   expand to `..`; #1287 R3), or a `..` that climbs above the repo is never inside it. `$PWD` alone is
   read as the compose file's directory, the narrower reading, so it only ever fires more. A leading
   `${VAR:-default}` is read as its default first, so `${APP:-./app}` stays a workspace. A
   workspace is a writable in-repo bind that is the project root (the compose file's directory, or a
   `..` above it that stays in the repo: `..` from `docker/` or `.devcontainer/`) or sits at the
   service's `working_dir:`, and is not itself a control-plane path. A mount whose in-repo path lies
   under a workspace's is skipped: the runner could already write it through the checkout.
   Consequences: `/`, `/home`, `/Users`, `/opt`, `~/code/app`, `${PWD}/..` and a root-level `..` (the
   directory above the checkout) never excuse anything, with or without `working_dir:`. Rounds 1 and 2
   of #1287 each found a hole in a case-by-case version of this rule; the invariant replaced it.
6. **Borders first.** The lines `compose-sensitive-host-mount` and `compose-writable-host-root-mount`
   report are recomputed without their pragma (RT003's `_sibling_lines`) and skipped, and so is any
   mount RT003's `_credential_shape` classifies as a credential. An SSH login path (`_ssh_login`)
   skips only the `compose-writable-host-root-mount` lines (`_writable_root_lines`); see Scope.
7. **Severity.** `medium` on a proven runner (the approved RT004 severity), `low` under
   `probable-writable-control-plane` on a probable runner, declared a review signal with the label
   hint.
8. **Aliases.** A runner whose `volumes:` or a `<<:` merge key uses a YAML alias gets one `low`
   `unread-alias` review finding (`compose_service_aliases_under`).
9. Opt-out: `# security: allow-runner-writable-control-plane` anywhere in the compose file
   (file-scoped, comment only).
10. Rules: `writable-control-plane` (medium), `probable-writable-control-plane` (low), `unread-alias`
    (low). Standards `OWASP-LLM:LLM06`, `CWE-250`.

## When NOT to flag

- The service is not a runner, proven or probable.
- The mount is read-only, a named volume, or a path outside the vocabulary above (`./bin`,
  `/opt/app/bin`, `./.github/ISSUE_TEMPLATE`, `./.git/objects`, `~/.claude-docker`).
- The mount sits inside the runner's own writable workspace (step 5).
- **The container path names agent config but the host path does not**
  (`./runner-claude:/home/agent/.claude`, `${CLAUDE_USER_DIR:-/tmp/.claude-docker}:/home/agent/.claude`).
  That is the runner's own state, the way a containerised agent keeps its login. It persists what a
  task writes, exactly as a named volume would, but nothing outside the runner loads it. It is also
  this rule's remediation for a shared `~/.claude`.
- A border guard or RT003 reports the same line (except an SSH login path, see Scope).
- A near miss of the SSH and git paths: `~/.gitconfig.d-notes`, `~/.config/gitk`,
  `~/.config/git/ignore`, `~/docs/.gitconfig`, `./.gitconfig`, `./fixtures/authorized_keys`,
  `~/.ssh/known_hosts` (RT003's, as part of `.ssh`), `./fixtures/.ssh/config`, `~/.ssh/config.bak`.
- **Socket proxies are not probable runners** (since #1286): `test_a_socket_proxy_build_is_not_a_probable_runner`.

## Tests

| Test | What it checks |
|---|---|
| `test_archon_runner_writing_host_agent_config_and_path_fires_medium` | Positive (**verified_by**): the Archon-built runner keeps its `.:/workspace`; a writable `~/.claude` and `/usr/local/bin` fire MEDIUM, quoting the OCI-label reason; the named volume stays silent. |
| `test_a_writable_host_control_plane_path_fires` | Positive: every family above in `~`/`$HOME`/`${HOME}`/`/home/<user>`/`/Users/<user>`/`${VAR:-default}`/Windows forms. |
| `test_only_the_host_path_is_read` | FP-bait: a runner-owned dir over its own `.claude`, and CI/PATH paths inside the container, are silent; the same container path fed from the host's `~/.claude` fires. |
| `test_long_syntax_and_flow_lists_fire` | Positive: long and flow syntax. |
| `test_a_read_only_mount_is_silent` | Both directions: `:ro`, `:ro,z`, `:readonly`, `read_only: true` are silent and the writable twin fires. |
| `test_a_runner_mount_that_is_not_a_control_plane_is_silent` | FP-bait: near-miss paths, a named volume, a `${VAR}` source with no default. |
| `test_a_named_volume_is_never_a_host_path` | FP-bait: `CLAUDE.md:/app/CLAUDE.md` is a named volume; the `./CLAUDE.md` twin fires. |
| `test_a_locally_built_llm_app_is_not_a_runner_here` | The provider-key signal stays off (as in RT002/RT003); the same app with the docker socket is probable. |
| `test_control_plane_files_inside_the_workspace_are_excluded` | The exclusion, in both directions: silent beside `.:/workspace`, firing without it. |
| `test_every_spelling_of_the_project_root_is_a_workspace` | `.`, `./`, `$PWD`, `${PWD}`, each against the firing twin. |
| `test_the_bind_at_working_dir_is_the_workspace` | `working_dir:` makes `./app` the workspace; without it, or for a sibling dir, the mount fires. |
| `test_the_workspace_excludes_only_what_it_already_exposes` | Narrowing check: outside the checkout, `..`, a PATH dir, and a read-only workspace all still fire. |
| `test_a_parent_dir_workspace_excludes_the_control_plane_inside_it` | #1287 R1: from `docker/`, `..:/workspace` at `working_dir:` excuses `../.github` and `../CLAUDE.md` (firing twin without it); `../../shared/.claude` still fires. |
| `test_a_bind_of_the_repo_root_from_a_subdir_is_the_workspace` | `..`, `../..` from `docker/`, `.devcontainer/`, `deploy/compose/` name the repo root, against the firing twin. |
| `test_an_intermediate_parent_inside_the_repo_is_a_workspace` | `..` from `deploy/compose/` (`deploy/`) is in the repo, so it excuses; firing twin without it. |
| `test_a_bind_not_provably_inside_the_repo_is_not_a_workspace` | Narrowing check, with and without `working_dir:`: a root-level `..`, `../..` from one level down, `${PWD}/..` and `$PWD/app` all still fire (#1287 R2 M1, L1). |
| `test_a_variable_after_the_start_is_never_inside_the_repo` | #1287 R3: `./${UP:-..}`, `./${UP}`, `./$UP`, `./app/${SUB:-x}` at `working_dir:` excuse nothing. |
| `test_a_leading_default_is_still_read_as_a_workspace` | The twin: `${APP:-./app}` (a leading default, resolved first) still excuses `./app/.claude`. |
| `test_a_host_path_outside_the_repo_is_never_a_workspace` | The invariant: `/`, `C:\`, `/home`, `/Users`, `/opt`, `/mnt`, `~/code/app` at `working_dir:` excuse nothing (#1287 R1 L1, R2 L2); a real checkout there still does. |
| `test_a_control_plane_or_credential_at_working_dir_is_not_a_workspace` | Narrowing check: `~/.claude`, `./.github` or `~` at `working_dir:` does not excuse what lies under it. |
| `test_a_writable_ssh_login_or_git_config_path_fires` | #1287 review: `.ssh`, `.ssh/authorized_keys`, `.ssh/authorized_keys2`, `.ssh/config`, `.ssh/rc` (stack review), `.gitconfig`, `.config/git`, `.config/git/config` in every home form (`~/`, `$HOME/`, `${HOME}/`, `/home/<user>/`, `/Users/<user>/`). |
| `test_a_defaulted_ssh_login_or_git_config_source_fires` | The same through `${VAR:-default}` and `${HOME:?msg}`. |
| `test_a_read_only_ssh_login_or_git_config_mount_is_silent` | FP-bait: `:ro`, `:ro,z`, `:readonly`, `read_only: true` are silent; the writable twin fires. |
| `test_a_near_miss_of_an_ssh_login_or_git_config_path_is_silent` | FP-bait: the near misses listed under "When NOT to flag". |
| `test_a_non_runner_writing_ssh_login_or_git_config_is_silent` | FP-bait: an image service and a locally built one with `command:`; the labelled twin fires. |
| `test_a_writable_git_config_on_a_probable_runner_is_a_low_review_signal` | The marker reads `.gitconfig` as git-credential evidence, so the mount is evidence and finding: LOW, surfacing. |
| `test_an_ssh_login_path_carries_the_read_and_the_write_finding` | The exception to one id per mount: this guard and RT003 or `compose-sensitive-host-mount` on the same line, and the siblings' pragmas do not silence it. |
| `test_a_writable_agent_login_store_carries_the_read_and_the_write_finding` | The second exception: a writable login store draws this guard and RT003, and RT003's pragma does not silence this one. |
| `test_a_credential_file_inside_a_login_store_stays_rt003s_alone` | Narrowing check for that exception: a token file inside a store is RT003's only. |
| `test_git_config_is_not_a_credential_so_only_this_rule_reports_it` | No RT003 or `compose-sensitive-host-mount` finding on a git config. |
| `test_multi_service_only_the_runner_fires` / `test_a_non_runner_writing_control_plane_paths_is_silent` | The runner gate. |
| `test_probable_runner_fires_low_as_a_review_signal` | Probable tier: LOW, surfacing, the label hint, "looks like it runs". |
| `test_a_mount_the_writable_host_root_guard_reports_is_left_to_it` / `test_a_sibling_pragma_does_not_resurface_the_mount_under_this_id` | Border FP-bait with `compose-writable-host-root-mount`, asserted on the sibling too, `/root/.ssh` and `/root/.gitconfig` included. |
| `test_a_mount_the_credential_mount_guard_reports_is_left_to_it` | Border with RT003, asserted on RT003 too. |
| `test_an_unreadable_sibling_anchor_defers_nothing` | A sibling finding without a line number gives a duplicate, not a miss. |
| `test_dev_compose_file_is_skipped` / `test_pragma_silences_the_file_and_a_quoted_one_does_not` / `test_applies_only_with_docker` | Dev files, the comment-only opt-out, the feature gate. |
| `test_every_alias_that_can_add_a_mount_is_reported` / `test_an_alias_that_cannot_add_a_mount_is_silent` | The alias rule in both directions. |
| `test_a_socket_proxy_build_is_not_a_probable_runner` | #1286's shared narrowing, both directions. |

## Known bypasses

- **Whatever the runner marker misses.** In the public sample above, 10 of the 12 services with a
  writable host control-plane mount were not recognised as runners (locally built agent images such as
  SWE-AF's `swe-agent` or ClaudeTeam, or images outside `AGENT_RUNNER_IMAGES`). The probable tier
  caught the other two: one fires here, and the other mounts `/root/.claude`, which
  `compose-writable-host-root-mount` already reports. Mounting an agent CLI's
  config is itself strong evidence of a runner, but making it a marker signal changes RT002, RT003
  and RT005 too, so it is left to a marker follow-up. Label a runner `agentsec.runner: "true"`.
- **A control-plane path inside a broader mount**: a writable `/home/<user>/projects` holds every
  checkout's `.github` and `.claude`; only the mounted path's own name is read.
- **The container side.** A runner that rewrites its own persisted config is not reported (see "When
  NOT to flag").
- **A PATH directory outside the list** (`/opt/<tool>/bin`, `~/.npm-global/bin`, `~/.bun/bin`), or a
  shell startup file outside a home directory.
- **Other files in `~/.ssh`.** Only the directory whole, `authorized_keys`, `authorized_keys2`,
  `config` and `rc` are read. `~/.ssh/environment` (loaded only with `PermitUserEnvironment yes`)
  and an `Include`d `~/.ssh/config.d/*` are not; RT003 still reports them as part of `.ssh`.
- **A non-default `AuthorizedKeysFile`** (`/etc/ssh/authorized_keys/%u`): only the home default is
  read. A system git config (`/etc/gitconfig`) is `compose-writable-host-root-mount`'s, as `/etc`.
- **`~/.zshenv` and other shell rc files outside the list** (`.zlogin`, `.bash_login`,
  `.config/fish/config.fish`): out of scope by maintainer decision on #1287; the five common ones are
  covered.
- **systemd user units** (`~/.config/systemd/user`): out of scope by decision on #1287; a unit only runs
  once it is enabled, and enabling needs the host user's `systemctl`.
- **XDG autostart** (`~/.config/autostart`): out of scope by decision on #1287; it needs a desktop
  session on the host, which a server running agents rarely has.
- **macOS LaunchAgents** (`~/Library/LaunchAgents`): out of scope by decision on #1287; loaded only at
  the next login or by `launchctl`, and a Linux runner host has none.
- **`extends:`, `volumes_from:`**, and a source with no default (`${CFG}:/x`) are not read.
- **Kubernetes, Nomad, plain `docker run -v`:** Compose only.

## What this guard does NOT prove

A finding does not prove the runner will write the path, and a silent guard does not prove the
runner cannot reach the host: the docker socket (`docker-socket-access`), a privileged container, or
a credential (RT003) are other routes.

# Citations

[1] GitHub issue #1195, "Guard idea: agent runtime posture" (Søren Isaksen, ITMC Ltd), and the
    maintainer decision of 2026-11-23 (the workspace exclusion).
[2] `coleam00/Archon` `docker-compose.yml` and `Dockerfile`, default branch `dev`, read 2026-12-21.
[3] agentsec checklist item `4-agent-runner-writable-control-plane` (§4).
[4] CWE-250.
[5] OWASP Top 10 for LLM Applications 2025, LLM06 Excessive Agency.
