---
type: Guard
title: "runner-credential-file-mount"
description: "An agent runner bind-mounts a credential from the host."
timestamp: "2026-12-25T12:00:00+00:00"
guard_id: "runner-credential-file-mount"
checklist_section: ["4"]
standards: ["CWE-522", "OWASP-LLM:LLM06"]
---

# An agent runner bind-mounts a credential from the host

_Author: Dean, 2026-12-21. Rule RT003 of the agent runtime posture set proposed by Søren Isaksen,
ITMC Ltd, on #1195._

---

## The threat

An agent runner is a container that executes code it did not ship: a coding agent's tool calls, a
repository's build and test commands, scripts that arrive in a pull request. A credential
bind-mounted into it from the host is a file that all of that code can read. A prompt injection in an
issue, or a malicious PR, does not need to escape the container to take the operator's SSH key, cloud
CLI credentials or npm publish token: it reads the file and sends it somewhere. A writable mount also
lets that code replace the file (an `authorized_keys`, a kubeconfig pointing at another cluster).
CWE-522 (Insufficiently Protected Credentials), OWASP-LLM:LLM06 (Excessive Agency).

## Why this guard fits the stack

Self-hosted agent servers need git and cloud access, and the quick way to give it is to mount the
operator's own credentials:

```yaml
services:
  app:
    build: .                          # Dockerfile is FROM an agent-runner image
    volumes:
      - ~/.ssh:/home/appuser/.ssh:ro  # so the agent can push
      - ~/.config/gh:/home/appuser/.config/gh
      - ./gcp-sa.json:/secrets/sa.json
      - ~/.claude:/home/appuser/.claude:ro  # the operator's subscription login
    secrets:
      - gh_token                      # Compose writes it to /run/secrets/gh_token
secrets:
  gh_token:
    file: ./gh_token.txt
```

Those are the operator's long-lived, broadly scoped keys, now in reach of every issue the agent reads.
Moving a token from `volumes:` to Compose `secrets:` does not change that: the runner's code reads
`/run/secrets/gh_token` as easily as any other file.
`compose-sensitive-host-mount` reports some of these paths for every service, but only absolute
`/home/<user>/...` short-syntax binds: `~/.ssh`, `${HOME}/.aws`, a long-syntax `source:`, and
credential files (`*.pem`, `.env`, service-account JSON) are outside it.

## Scope

| Host path of a bind mount | On an agent runner | On any service |
|---|---|---|
| `/home/<user>/.ssh` and siblings, `/home/<user>`, `/root/...` (short syntax) | `compose-sensitive-host-mount` / `compose-writable-host-root-mount` | the same |
| `~/.ssh`, `$HOME/.aws`, a long-syntax `source:`, a credential file, an agent CLI login store | **this guard** | nothing |
| A Compose secret in the service's own `secrets:` | **this guard** (proven runners) | nothing |
| A named volume (`agent_home:/home/agent`) | nothing (not a host path) | nothing |

One mount never carries both rule ids.

## Detection design

1. `applies()`: `"docker" in profile.features`. Scans `iter_compose_files`, skipping
   `is_dev_compose_file` files, as every compose guard does.
2. Per service (`iter_compose_services`), the runner marker
   `compose_service_runs_untrusted_code(body, compose_file=..., root=...)` decides whether it is a
   runner (the label, a known runner image, a headless agent command, or a locally built Dockerfile
   that starts `FROM` a runner image or carries a runner's OCI source label). Its reason is quoted in
   every finding.
3. `compose_service_mounts` reads `volumes:` (short, long and flow syntax). Only `kind == "bind"`
   counts; a named or anonymous volume is never a host path. A leading `${VAR:-default}` is read as
   its default.
4. The host path is classified by `_credential_shape`:
   - a component that is a credential directory: `.ssh`, `.aws`, `.kube`, `.gnupg`, `.docker`,
     `.azure`, `.config/gh`, `.config/gcloud`, `.config/github-copilot` (the Copilot login store),
     `secrets`/`secret`/`credentials`/`creds`;
   - an agent CLI login store, matched only as the FIRST component under a home directory (`~`,
     `$HOME`, `${HOME}`, `${VAR:-~/...}`, `/home/<user>`, `/Users/<user>`, `/root`): `.claude` (the
     Claude Code login store, and anything inside it such as `.claude/.credentials.json`),
     `.claude.json` (a file: the Claude Code account state and MCP server config), `.codex`,
     `.gemini`, `.copilot` (the Copilot CLI), and OpenCode's `.local/share/opencode` (its
     `auth.json`), which must start the path under the home directory. The name must match exactly (`~/.claude-backup-notes`, `~/.claudeX` are not stores),
     and a project's own `./.claude` or `~/src/app/.claude` holds settings, skills and commands, not
     a login. Mounting a store `:ro` is the usual way to hand a container a subscription login, so
     it fires like any `:ro` credential (MEDIUM; HIGH when writable);
   - a whole home directory (`~`, `$HOME`, `${HOME}`, `/home/<user>`, `/Users/<user>`, `/root`) or
     its `.config`;
   - a credential file by name: an SSH private key (`id_*` with no extension, `*_rsa`, `*_dsa`,
     `*_ecdsa`, `*_ed25519`), a private key or keystore (`.key`, `.pem`, `.p12`, `.pfx`, `.jks`,
     `.keystore`, `.p8`, `.ppk`), an env file (`.env`, `.env.<stage>`, `<name>.env`), a kubeconfig,
     a service-account or API key JSON (a `key`/`keyfile`/`sa`/`serviceaccount` word,
     `service-account`, `client_secret`), a registry or VCS token file (git's credential store,
     `.netrc`, `_netrc`, `.npmrc`, `.pypirc`, `.pgpass`, `.dockercfg`), or a name that ends in
     `secret(s)`, `credential(s)`, `creds` or `token` (or in `key` after one of those).
5. **Siblings first.** The lines `compose-sensitive-host-mount` and `compose-writable-host-root-mount`
   report are recomputed (their `_scan`, without their pragma) and skipped. Recomputing rather than
   re-deriving their predicates means "silent where they fire" holds by construction, and skipping
   their pragma means a mount the user audited under either guard does not re-surface under this id.
6. **Severity.** Proven runner: `high`, or `medium` when the mount is `:ro`/`read_only: true`.
   Read-only stops the runner's code changing the file, not reading it, so it lowers and never
   silences.
7. **Probable tier.** A service the marker does not prove, but
   `compose_service_probably_runs_untrusted_code(body, provider_key_counts=False)` flags (built
   locally, runs its image's own command, and mounts the docker socket or a git credential), gets the
   same check one step lower (`medium`, `:ro` `low`) under `probable-credential-mount`, declared a
   review signal. When a git-credential mount (`~/.ssh`) is the evidence, that mount is also the
   finding; the finding then rests on "a locally built service with no command of its own mounts a
   credential", which is why it is capped and surfaced. The provider-key signal is off, as in RT002:
   a locally built LLM app that mounts a cloud service-account key (the ordinary Vertex or Bedrock
   setup) is not a runner.
8. **Compose secrets.** A PROVEN runner that lists a secret in its own `secrets:` (short syntax
   `- gh_token` or `[gh_token]`, long syntax `- source: gh_token` with an optional `target:`, or a
   flow `{source: gh_token}`) gets one `compose-secret` finding per secret, read through
   `compose_service_secrets`. Compose writes the secret into the container as the file
   `/run/secrets/<name>` (or the `target:`), so the runner's code reads it like any mounted file.
   The finding names where the secret comes from, read from the top-level `secrets:` by
   `compose_secret_definitions`.
   **The source choice: every source fires.** A `file:` secret is a host file copied in, the same
   exposure as a `:ro` bind mount. An `environment:` secret is a variable of the shell that runs
   Compose, written into the same `/run/secrets/` file. An `external:` secret is created outside
   the file (`docker secret create`) and still lands there. A name with no definition in this file
   (defined in an override file, or a typo) is still a secret the runner was handed. In each case
   the runner's code can read the value, and a Compose secret is a secret by declaration, so no
   name vocabulary is applied and no source is exempt. Severity `medium`: Compose mounts a secret
   read-only, which stops tampering, not reading (the `:ro` mount severity). `build:`'s own
   `secrets:` are build-time secrets, absent when the container runs, and are not read. The
   probable tier does not read `secrets:` (a review-signal tier stays on `volumes:` alone).
9. **Aliases.** A runner whose `volumes:`, `secrets:` (proven runners) or a `<<:` merge key uses a
   YAML alias gets one `low` `unread-alias` review finding, through `compose_service_aliases_under`
   (the line-ownership rule RT002 uses, now shared in `base.py`). An alias on `logging:` or
   `environment:` cannot add a mount and is ignored.
10. Opt-out: `# security: allow-runner-credential-file-mount` anywhere in the compose file
    (file-scoped, comment only). It silences every rule below.
11. Rules: `credential-mount` (high, `:ro` medium), `probable-credential-mount` (medium, `:ro` low),
    `compose-secret` (medium), `unread-alias` (low). Standards `OWASP-LLM:LLM06`, `CWE-522`.

## When NOT to flag

- The service is not a runner, proven or probable. A web server mounting its TLS key is ordinary.
- The mount is a named volume, the workspace (`.:/workspace`), or a path with no credential shape.
- The file is a public half or a certificate: a `pub`/`public` word (`id_rsa.pub`, `public.key`), or a
  `.pem`/`.jks` whose name says certificate (`ca.pem`, `fullchain.pem`, `truststore.jks`) and has no
  `key`/`priv`/`private` word.
- The file is a template: an `example`/`sample`/`template`/`tmpl`/`dist` word (`.env.example`).
- **Both exemptions below silence a generic name only**, one that is a credential by its words alone
  (a `secrets`/`secret`/`credentials`/`creds` directory, a name ending `token`/`secret(s)`/
  `credential(s)`/`creds`). A specific shape (env file, key or keystore, SSH key, token file,
  kubeconfig, `.ssh`/`.aws`/... directory) fires wherever it sits and whatever its extension.
  `test_the_exemptions_never_silence_a_specific_shape` pins this across source-tree and host prefixes.
- A generic name on a source or doc file (`.py`, `.go`, `.js`/`.ts`, `.rs`, `.java`, `.rb`, `.md`,
  `.rst` ...): `./src/token.py`, `./secrets/rotate.py`, `secrets/README.md`. Shell and HTML are not in
  that list: a `.sh` often exports keys (`aws-credentials.sh` fires).
- A project-relative mount that ENDS at a bare generic directory under a source dir (`src`, `lib`,
  `pkg`, `internal`, `cmd`, `packages`, `test(s)`, `docs`, `node_modules`, `site-packages`):
  `./src/secrets` is a package such as Python's `secrets` module. A file inside it
  (`./src/secrets/gh.json`) still fires, and a host path never counts as a source tree:
  `~/src/app/secrets` fires.
- `.gitconfig` (configuration, not a credential store), `.envrc`.
- A path that only names an agent: `~/.claudeX`, `~/.claude-backup-notes`, `~/.claude.json.d`,
  `~/.codex-notes`, `~/claude`, `~/projects/claude`, `~/.config/claude`, a project's `./.claude`,
  `./.gemini` or `./.codex`, and `.config/github-copilot-themes`; `~/.copilot-notes`, a project's
  `./.copilot`, `~/.local/share/opencode-themes`, `~/.local/share` and `./.local/share/opencode`.
- A runner that lists no Compose secret of its own: a top-level secret only another service uses,
  or `build:`'s build-time `secrets:`.
- A dev compose file, or a file carrying the pragma.
- **Socket proxies are not probable runners** (since #1286): a service whose Dockerfile's last stage is
  `FROM` a `DOCKER_SOCKET_PROXY_IMAGES` image (Tecnativa, linuxserver, wollomatic) is not read as a
  probable runner even though it mounts the docker socket, because a socket proxy mounts it for its
  clients. `test_a_socket_proxy_build_is_not_a_probable_runner` pins both directions.

## Tests

| Test | What it checks |
|---|---|
| `test_runner_credential_mounts_fire_high_and_read_only_medium` | Positive (**verified_by**): the Archon-built runner fires HIGH on a writable service-account key and MEDIUM on `~/.ssh:ro`, quoting the OCI-label reason; the named volume and the non-runner postgres stay silent. |
| `test_a_credential_shaped_host_path_fires_on_a_runner` | Positive: every directory and file family above, `~`/`$HOME`/`${HOME}`/`${VAR:-~/.ssh}` forms, quoted, long and flow syntax. |
| `test_git_credential_store_mount_fires` | Positive: git's credential store. |
| `test_read_only_lowers_but_never_silences` | Narrowing check: `:ro`, `:ro,z`, `read_only: true` lower to MEDIUM; `:rw` stays HIGH. |
| `test_flow_volume_list_fires_per_credential` | Positive: a flow list, one finding per credential. |
| `test_multi_service_only_the_runner_fires` | Runner gate in a two-service file. |
| `test_probable_runner_fires_one_step_lower_as_a_review_signal` / `test_a_git_credential_that_makes_the_runner_probable_is_itself_reported` | Probable tier: MEDIUM/LOW, surfacing, the label hint; the self-evidence case. |
| `test_a_non_runner_mounting_credentials_is_silent` / `test_a_locally_built_llm_app_with_a_service_account_is_not_a_runner_here` | FP-bait: the runner gate, and the provider-key signal staying off. |
| `test_a_runner_mount_that_is_not_a_credential_is_silent` | FP-bait: workspace, source dirs, named volumes, the socket, public keys, certificates, templates, `.gitconfig`, a commented mount, a project dir whose name merely contains `secret`/`token`. |
| `test_a_mount_a_sibling_guard_reports_is_left_to_it` | Border FP-bait: silent where the sibling fires on the same line (asserted on the sibling too). |
| `test_a_sibling_pragma_does_not_resurface_the_mount_under_this_id` | A sibling's audited mount stays quiet here. |
| `test_a_mount_only_this_guard_reads_still_fires_beside_a_sibling_hit` | Narrowing check: the deferral is per line, not per file. |
| `test_dev_compose_file_is_skipped` / `test_pragma_silences_the_file_and_a_quoted_one_does_not` | Dev files; the opt-out works as a comment only. |
| `test_an_aliased_volume_list_on_a_runner_is_reported_as_unread` / `test_every_alias_that_can_add_a_mount_is_reported` / `test_an_alias_that_cannot_add_a_mount_is_silent` | The alias rule in both directions. |
| `test_credential_shape_edges` | Classifier edges: defaults, Windows paths, home `.config`, a `cert-key.pem`. |
| `test_source_code_named_like_a_secret_is_silent` | FP-bait: source and docs files and source-tree `secrets`/`credentials` packages. |
| `test_a_secrets_store_still_fires_beside_the_source_exemption` | Narrowing check: `./secrets`, `./deploy/secrets`, `token.txt`, and an env file or key under `src/` still fire. |
| `test_documented_vocabulary_choices_fire` | Pinned: `.ssh/known_hosts`, `.ssh/config` and a `server.pem` fire (a vocabulary choice, not an accident). |
| `test_only_a_proven_runner_is_called_one_in_the_message` | A probable runner's message says it "looks like" one. |
| `test_the_exemptions_never_silence_a_specific_shape` | Invariant: 17 specific shapes under 12 source-tree, secrets-dir and host-checkout prefixes all classify. |
| `test_a_generic_name_outside_the_package_exemption_still_fires` | Narrowing check: `~/src/app/secrets`, a file inside `src/secrets/`, `src/github_token`, `src/token.txt`, `.sh` files fire HIGH. |
| `test_an_unreadable_sibling_anchor_defers_nothing` | A sibling finding without a line number gives a duplicate, not a crash or a miss. |
| `test_an_agent_cli_login_store_fires_even_read_only` / `test_a_writable_login_store_is_high` | Positive: `~/.claude`, the `~/.claude.json` file, a file inside `.claude/`, `.codex`, `.gemini`, `.config/github-copilot`, through `~`, `$HOME`, `${HOME}`, `${VAR:-~/...}`, `/home/<user>`, `/Users/<user>` and a long-syntax `/root` source; `:ro` is MEDIUM, writable HIGH. |
| `test_a_path_that_only_names_an_agent_is_not_a_login_store` | FP-bait (mutation-proven): near-miss names, a project's own `.claude`/`.gemini`/`.codex`, `github-copilot-themes`. |
| `test_a_non_runner_mounting_a_login_store_or_using_secrets_is_silent` | FP-bait: the runner gate covers both new paths. |
| `test_a_runner_given_a_compose_secret_fires_short_form` / `test_a_runner_given_a_compose_secret_fires_long_form` / `test_every_compose_secret_syntax_fires` | Positive: short, long and flow syntax; the target path and the source named in the message. |
| `test_every_secret_source_fires_and_is_named` | The source choice: `file:`, flow `{file: ...}`, `environment:`, `external:` (both spellings) and an undefined name all fire. |
| `test_a_runner_without_runtime_secrets_is_silent` / `test_a_probable_runner_secret_is_not_read` | FP-bait: another service's secret, `build:` secrets; the probable tier's documented scope. |
| `test_an_aliased_secret_list_on_a_runner_is_reported_as_unread` | `secrets: *alias` on a runner is an unread alias. |
| `test_pragma_silences_login_store_and_secret_findings` | The file pragma silences the new findings; a quoted one does not. |

## Known bypasses

- **Whatever the runner marker misses** (see `runner-secret-in-env`): a runner it does not recognise
  gets no finding unless the probable tier catches it. Label a runner `agentsec.runner: "true"`.
- **A credential inside a broader mount.** The workspace mount (`.:/workspace`) often carries a
  `.env`, and a mount of `/home/<user>/projects` can hold keys; only the mounted path's own name is
  read, never the directory's contents.
- **Agent login state kept elsewhere.** A login store is read only directly under a home path: a
  copy at `./agent-home/.claude`, a Windows `C:\Users\<user>\.claude`, or a store the vocabulary
  does not list (`~/.config/claude`, `~/.cursor`, `~/.aider*`) is not reported. A store kept in a
  named volume (Archon's own setup) is not a host path and is out of scope.
- **A writable login store draws two findings.** A writable share of a host login store (`~/.claude`, `~/.claude.json`,
  `~/.codex`, `~/.gemini`) is reported here (HIGH, the runner can read the login) and by
  `runner-writable-control-plane` (RT004, for what the runner can plant there). They are different
  claims with different fixes, so neither suppresses the other.
- **A credential under a name the vocabulary does not know** (`./deploy/material.bin`,
  `apikey.json`, `auth.json`, `credentials.tfrc.json`), or a real secrets directory mounted whole from
  under the project's source tree (`./src/secrets`, `./internal/credentials` holding keys, not code).
- **Compose `configs:`, and secrets the reader does not reach.** `configs:` are not read (they are
  meant for non-secret configuration, though a key put there is just as readable). A Compose secret
  on a probable-only runner, or one added through an alias or `extends:`, is not reported as a
  secret (an alias gets `unread-alias`). A top-level `secrets:` written as one flow mapping is not
  read, so its secrets are reported as "not defined in this file" (they still fire).
- **`extends:`.** Volumes a service inherits from another file or service are not read, and unlike a
  YAML alias no `unread-alias` finding is made for it.
- **A source with no default** (`${SSH_DIR}:/root/.ssh`): the host path is only known at run time, so
  the mount reads as `unknown` and is skipped. `${SSH_DIR:-~/.ssh}` is read as its default.
- **Kubernetes, Nomad, plain `docker run -v`:** Compose only.

## What this guard does NOT prove

A finding does not prove the file holds a live credential, and a silent guard does not prove the
runner holds none: credentials can arrive in its environment (RT002, `runner-secret-in-env`), baked
into the image, or from a neighbouring service on a shared network (RT005,
`runner-shared-network-datastore`).

# Citations

[1] GitHub issue #1195, "Guard idea: agent runtime posture" (Søren Isaksen, ITMC Ltd), and ITMC's
    field report of 2026-12-18 on Archon.
[2] `coleam00/Archon` `docker-compose.yml` and `Dockerfile`, default branch `dev`, read 2026-12-21.
[3] agentsec checklist item `4-agent-runner-credential-file-mount` (§4).
[4] CWE-522.
[5] OWASP Top 10 for LLM Applications 2025, LLM06 Excessive Agency.
