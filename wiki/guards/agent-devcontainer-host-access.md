---
type: Guard
title: "agent-devcontainer-host-access"
description: "A dev container that holds a coding agent is given host credentials, the host Docker socket or privileged mode."
timestamp: "2026-12-25T00:00:00Z"
guard_id: "agent-devcontainer-host-access"
checklist_section: ["4"]
standards: ["OWASP-LLM:LLM06", "OWASP-ASI:ASI03", "CWE-250", "CWE-522"]
---

# Dev container gives a coding agent host credentials or host control

A dev container is a common way to run a coding agent with fewer prompts: whatever it does, it does
in there. A mount of `~/.ssh` or of the Docker socket quietly takes that back.

## The threat

A coding agent runs shell commands while reading text other people wrote. If a prompt injection gets
through, the container is the boundary that is left. `devcontainer.json` can open it in two ways:

- **Credentials.** A bind mount of the host's `~/.ssh`, `~/.aws`, `~/.kube`, `~/.config/gcloud` or
  `~/.config/gh` puts the developer's own long-lived credentials where any command can read them
  (CWE-522). `readonly` stops a change, not a copy.
- **The host.** The Docker socket lets a process start a container that mounts the host's root
  filesystem. `--privileged` exposes host devices and lifts the kernel confinement. Both lead to root
  on the host (CWE-250).

## Why this guard fits the stack

The file is committed, so one developer's convenience becomes the default for everyone who opens the
repo. The compose and Kubernetes guards read the same mistakes in their own files; none of them reads
`devcontainer.json`. In 239 public files sampled by GitHub code search on 2026-12-25 (picked for
mounts, the socket or `--privileged`), 20 hold an agent and one of these grants, 27 findings in all.
Each was read by hand and is what the rule says it is.

## Detection design

1. **`applies()`** returns `True`; the file belongs to no one stack.
2. **Files:** `devcontainer.json` and `.devcontainer.json`, parsed as JSON with comments and trailing
   commas. A file that does not parse is skipped.
3. **An agent is present** when the file, comments removed, names one: the `claude-code` feature, whatever its tag; the
   Claude Code, Cline or Codex editor extension; an agent CLI package or installer; `CLAUDE_CONFIG_DIR`
   or `CODEX_HOME`; a `.claude`, `.codex` or `.gemini` directory. Otherwise the Dockerfile it builds
   from is read for an agent CLI install. With no agent, nothing fires.
4. **`host-credentials`** (MEDIUM): a bind source, from `mounts` (string or object form), `workspaceMount`, or
   `-v` / `--volume` / `--mount` in `runArgs`, that is a credential store under the host's home, or the
   home directory itself. Home is `${localEnv:HOME}`, `${localEnv:USERPROFILE}`, `~`, `$HOME` or a
   literal home path. `.ssh` counts whole or by a default key name (`id_ed25519`).
5. **`host-control`** (HIGH): a `docker.sock` bind, the `docker-outside-of-docker` feature,
   `"privileged": true`, or `--privileged` in `runArgs`.
6. **Pragma:** `// security: allow-agent-devcontainer-host-access` on the line, or alone on the line
   above. It covers the mount written there, not another mount of the same or a wider path on a different line.
7. **Standards:** `["OWASP-LLM:LLM06", "OWASP-ASI:ASI03"]` plus `CWE-522` for credentials or `CWE-250`
   for host control. Maps to `4-agent-devcontainer-host-access`.

## When NOT to flag

- The same mounts in a container with no agent: the container is a toolchain there, not a boundary.
- GitHub Copilot's extension on its own, which most repos list for completions.
- A named volume (`type=volume`), whatever it is called.
- The agent's own config directory (`~/.claude`): it needs its login to work.
- One key made for the container (`~/.ssh/project-deploy-ed25519`), `known_hosts`, or a `.pub` file.
- A project directory that shares a name (`${localWorkspaceFolder}/.aws`).

## Tests

| Test | What it checks |
|---|---|
| `test_agent_with_host_credentials_and_socket_fires` | both rules, each at its own severity |
| `test_other_config_locations_are_read` | `.devcontainer.json` at the root and a named config in a subdirectory |
| `test_host_credential_sources_fire` | each store and home spelling, in all five mount syntaxes |
| `test_host_control_fires_high` | privileged (flag and key), the socket by `-v`, the docker-outside-of-docker feature |
| `test_volumes_own_config_and_scoped_files_are_silent` | the shapes listed above under "When NOT to flag" |
| `test_host_access_without_an_agent_is_silent` / `test_each_agent_marker_counts` / `test_an_agent_installed_by_the_dockerfile_counts` | what is and is not an agent, a commented-out install included |
| `test_comments_are_neither_grants_nor_agents` | commented-out mounts and mentions do nothing |
| `test_line_and_pragma` | the finding is on the mount, not on a command naming the same path; the pragma counts in a comment, not in a string |
| `test_a_pragma_does_not_cover_a_second_mount_of_the_same_store` | a reviewed mount does not hide another one |
| `test_a_pragma_covers_only_the_mount_it_is_on` | a reviewed mount does not hide the same path bound again, its parent store or the whole home, in either order and both mount forms |
| `test_each_grant_is_reported_on_its_own_line` | a home bind is not placed on the line of a store under it |
| `test_a_byte_order_mark_does_not_hide_the_file` | a file saved with a BOM is still read |
| `test_unusable_config_is_silent` | empty, broken or wrongly typed files |
| `test_scan_stays_linear_on_many_mounts` | linear growth on 2000 to 16000 mounts |
| `test_scan_stays_linear_on_one_long_line_of_reviewed_mounts` | linear growth on 1000 to 8000 reviewed mounts on one line |

## Known bypasses

- **A compose-based dev container** (`dockerComposeFile`): its mounts are in the compose file, which
  the compose guards read without knowing an agent is there.
- **The `docker-in-docker` feature**, which runs the container privileged on its own. It is widely
  used and is not reported.
- **An agent installed out of sight:** by a script, a prebuilt image, or by hand after the container
  is open.
- **Forwarded access:** VS Code forwards the SSH agent and Git credentials without any mount.
- **Other host paths** (`/`, `/etc`), single capabilities (`--cap-add=SYS_ADMIN`), and mount values
  built from other variables.

## What this guard does NOT prove

That the agent is contained. A clean result means this file does not hand over these stores or the
host. The network, the workspace itself and whatever tokens the developer types in are still there.

# Citations

[1] agentsec checklist item `4-agent-devcontainer-host-access` (§4)
[2] CWE-250 (Execution with Unnecessary Privileges); CWE-522 (Insufficiently Protected Credentials);
    OWASP-LLM:LLM06 (Excessive Agency); OWASP-ASI:ASI03 (Identity and Privilege Abuse)
[3] Development Containers specification, `devcontainer.json` reference: `mounts`, `runArgs`,
    `privileged`, `features`
