---
type: Guard
title: "agent-image-blanket-sudo"
description: "A container image that installs a coding agent also grants blanket passwordless sudo."
timestamp: "2026-12-25T00:00:00Z"
guard_id: "agent-image-blanket-sudo"
checklist_section: ["4"]
standards: ["OWASP-LLM:LLM06", "OWASP-ASI:ASI03", "CWE-250"]
---

# Coding-agent image grants blanket passwordless sudo

An image that installs a coding agent and gives its user `NOPASSWD: ALL` runs the agent as root in
all but name. The non-root user stops being a limit at the moment it matters most: when a prompt
injection is choosing the commands.

## The threat

Coding agents read files, issues, web pages and tool output that other people wrote, and then run
shell commands. Images that hold one create a non-root user for it, often because the CLI refuses to
skip permission prompts as root. A sudoers line for that user undoes the separation (CWE-250). A
command the agent was talked into can then:

- flush the egress firewall the image sets up at start, and send data out;
- rewrite root-owned hooks, managed settings or audit wrappers meant to constrain the agent;
- use whatever the container was given (a mounted Docker socket, an added capability, a host path)
  with full rights, which is where a container escape starts.

The scope is the container. That is why the finding is MEDIUM, not HIGH.

## Why this guard fits the stack

Agent sandboxes and devcontainers are now ordinary parts of an LLM project, and they are copied from
one repo to the next. In 144 public Dockerfiles that mention both an agent CLI and `NOPASSWD`
(GitHub code search, 2026-12-25), this guard fires on 106. Most of the others grant one script, the
reference devcontainer's `NOPASSWD: /usr/local/bin/init-firewall.sh`, which is the fix.

## Detection design

1. **`applies()`** returns `True`; a repo with no Dockerfile costs one directory walk.
2. **Files:** `Dockerfile`, `Dockerfile.<x>` and `*.dockerfile`, in any directory (a
   `.devcontainer/` included). Continuations are joined, comments inside them dropped, and a
   `RUN <<EOF` body is read as part of its instruction.
3. **Per build stage**, with the state of the stage it is built `FROM`, it tracks:
   - **an agent CLI installed by a `RUN`:** `@anthropic-ai/claude-code`, `claude.ai/install.sh`,
     `@openai/codex`, `@google/gemini-cli`, `@github/copilot`, `@qwen-code/qwen-code`,
     `opencode-ai`, `opencode.ai/install`, `cursor.com/install`, `aider-chat`, `aider-install`;
   - **a blanket grant:** a `RUN` that names `/etc/sudoers` or `visudo` and holds
     `ALL=(runas) NOPASSWD: ALL`, where the runas user is `ALL`, `root` or absent. Other sudoers
     tags (`SETENV:`) may sit beside `NOPASSWD:`.
   - Removing the sudoers file the grant was written to, or the `sudo` package, clears it, in a later
     `RUN` or further on in the same one (grant, build, remove). In the same `RUN` the removal must be
     certain and last: with a `||` or an `if` after the rule (`visudo -cf F || rm F`), or when a sudoers
     file is named again after the `rm`, the grant still counts. `rm` counts only as a command: quoted
     text and a trailing comment do not. Past 100 grants in a stage, only removing `sudo` clears the rest.
4. **Fires** MEDIUM once per grant, at the granting instruction, when a stage ends with both.
5. **Pragma:** `# security: allow-agent-image-blanket-sudo` on the line above the instruction or on
   any of its lines.
6. **Severity/standards:** `medium`, `["OWASP-LLM:LLM06", "OWASP-ASI:ASI03", "CWE-250"]`. Rule id
   `agent-image-blanket-sudo/nopasswd-all`. Maps to `4-agent-image-blanket-sudo`.

## When NOT to flag

- A grant limited to named commands (`NOPASSWD: /usr/local/bin/init-firewall.sh`).
- A runas list that cannot become root (`ALL=(app) NOPASSWD: ALL`, `ALL=(:group) NOPASSWD: ALL`).
- A build or development image with blanket sudo and no agent. It is a weaker finding, and common
  enough (tens of thousands of public Dockerfiles) that reporting it would bury this one.
- A grant in one stage and an agent in another that is not built from it.

A build stage that holds both does fire, even if the shipped image is another stage: development images
are often built with `--target`, and the agent can run in the stage itself.

## Tests

| Test | What it checks |
|---|---|
| `test_agent_with_blanket_sudo_fires` / `test_grant_before_the_install_fires` | both halves in either order → MEDIUM at the grant's line |
| `test_dockerfile_names_agents_use_fire` | `.devcontainer/Dockerfile`, `Dockerfile.agent`, `agent.dockerfile` are read |
| `test_blanket_grant_spellings_fire` | grant spellings from public agent images, a continued `RUN` with a comment inside, a heredoc |
| `test_scoped_or_absent_grant_is_silent` | scoped commands, a non-root runas, a rule that keeps the password, no sudoers write, a deleted or commented-out rule |
| `test_each_agent_cli_fires` / `test_blanket_sudo_without_an_agent_is_silent` | an install of each CLI fires; another package, an SDK, a comment or an `ENV` does not count as one |
| `test_halves_in_unrelated_stages_are_silent` / `test_halves_joined_through_a_base_stage_fire` | stages are separate unless one is built from the other |
| `test_one_grant_shared_by_two_agent_stages_is_one_finding` | one grant, one finding |
| `test_a_removed_grant_is_silent_and_a_later_one_fires` | `rm /etc/sudoers.d/node` clears the grant; a later grant is reported at its own line |
| `test_removing_another_sudoers_file_leaves_the_grant` / `test_removing_the_granted_file_is_silent` | only removing the file the grant was written to, by name, glob or directory, clears it |
| `test_a_partly_quoted_path_is_one_path` | `/etc/sudoers.d/"$USERNAME"` is the same file as without the quotes |
| `test_a_rule_put_in_by_sed_is_not_filed_under_another_file` | `sed -i` on `/etc/sudoers` beside a redirect to another file |
| `test_rm_that_is_only_text_leaves_the_grant` / `test_rm_as_a_command_clears_the_grant` | an echoed or commented `rm` does nothing; one after `&&`, `then`, `sh -c` or in a heredoc clears |
| `test_a_grant_removed_by_its_own_run_is_silent` | a temporary grant is silent; remove then grant again fires |
| `test_removing_one_of_two_grants_reports_the_other` | grants are tracked by file; removing `sudo` clears all |
| `test_a_build_stage_that_holds_both_fires` | a stage that is not shipped still counts |
| `test_pragma_reaches_its_own_instruction_only` | the pragma above or inside the instruction counts, at the top of the file it does not |
| `test_scan_stays_linear_on_chained_stages` | linear growth on 1000 to 8000 stages, each built from the last |
| `test_scan_stays_linear_on_a_run_of_spaces_after_tee` / `test_scan_stays_linear_on_many_grants_and_removals` | linear growth on 20000 to 160000 spaces, and on 500 to 4000 grants with as many removals |

## Known bypasses

- **An agent copied from another stage** (`COPY --from=node /usr/local /usr/local`): what a `COPY`
  brings over is not known, so the stages stay separate. Three of the 144 sampled files do this.
- **An agent installed another way:** a script in the repo, a base image that already has it, a
  devcontainer feature, or a CLI not in the list.
- **A sudoers file in the repo** brought in with `COPY`, or a rule built from variables.
- **Other routes to root:** the `docker` group, a setuid binary, `USER root`.
- **A narrow-looking grant that is not narrow**, such as `NOPASSWD: /usr/bin/apt-get` (package
  scripts run as root).

- **A conditional removal in a later `RUN`** (`RUN visudo -cf F || rm F`) is taken as a removal.
- A temporary grant whose `RUN` has an unrelated `||` (`make || true && rm F`) is reported although it is
  gone from the image.

## What this guard does NOT prove

That the agent is contained. It reads one grant in the Dockerfile; how the container is started
(`--privileged`, mounts, network) decides much of the real risk and is read by other guards, if at all.

# Citations

[1] agentsec checklist item `4-agent-image-blanket-sudo` (§4)
[2] CWE-250 (Execution with Unnecessary Privileges); OWASP-LLM:LLM06 (Excessive Agency);
    OWASP-ASI:ASI03 (Identity and Privilege Abuse)
[3] `sudoers(5)`: runas lists, `NOPASSWD` and the other tags
