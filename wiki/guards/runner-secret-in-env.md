---
type: Guard
title: "runner-secret-in-env"
description: "A secret reaches an agent runner's environment."
timestamp: "2026-12-21T12:00:00+00:00"
guard_id: "runner-secret-in-env"
checklist_section: ["4"]
standards: ["CWE-522", "OWASP-LLM:LLM06"]
---

# A secret reaches an agent runner's environment

_Author: Dean, 2026-12-21. Rule RT002 of the agent runtime posture set proposed by Søren Isaksen,
ITMC Ltd, on #1195; ITMC's field report on Archon is the case it was built against._

---

## The threat

An agent runner is a container that executes code it did not ship: a coding agent's tool calls, a
repository's build and test commands, scripts that arrive in a pull request. Every secret in that
container's environment is readable by all of that code (`env`, `/proc/self/environ`, a child
process's inherited environment). A prompt injection in an issue, or a malicious PR, does not need to
escape the container to take a GitHub token or an LLM provider key: it only needs to print the
environment and send it somewhere. CWE-522 (Insufficiently Protected Credentials), OWASP-LLM:LLM06
(Excessive Agency).

## Why this guard fits the stack

Agent servers ship as Compose files, and the documented setup is to put every credential in `.env`
and load it into the agent service:

```yaml
services:
  app:
    build: .            # Dockerfile carries Archon's OCI source label
    env_file: .env      # GitHub token, Claude/Codex auth, database URL
```

That is the shape of `coleam00/Archon`'s own `docker-compose.yml` (read 2026-12-21), the case ITMC
reported. `compose-credential-env-literal` does not see it, by design: nothing is written in the file.

## Scope

| Value of a secret-named variable | On an agent runner | On any service |
|---|---|---|
| A literal (`hunter2`, `${VAR:-hunter2}`) | `compose-credential-env-literal` | `compose-credential-env-literal` |
| Supplied at run time (`${VAR}`, `$VAR`, `${VAR:-}`, `- VAR`) | **this guard** | nothing (normal practice) |
| Loaded with `env_file:` | **this guard** | nothing |

One value never carries both rule ids.

## Detection design

1. `applies()`: `"docker" in profile.features`. Scans `iter_compose_files`, skipping
   `is_dev_compose_file` files, as every compose guard does.
2. Per service (`iter_compose_services`), the runner marker
   `compose_service_runs_untrusted_code(body, compose_file=..., root=...)` decides whether it is a
   runner: the `agentsec.runner: "true"` label, a known runner image, a headless agent command, or a
   locally built Dockerfile that starts `FROM` a runner image or carries a runner's OCI source label.
   Its reason is quoted in every finding.
3. `compose_service_env` reads `environment:` in all its forms (block list, block mapping, flow). A
   variable fires when its name holds a secret (`is_secret_env_name`, minus the names below) and its
   value is supplied at run time: `None` (a bare name) or `is_compose_interpolation_only`.
4. `compose_service_env_files` reads `env_file:` (scalar, list, long `- path:` form). Each file fires
   once on the reference, naming it. The file is never read: it may not be in the repository, and
   reading it would put secret values next to findings.
5. **Probable tier.** A service the marker does not prove, but
   `compose_service_probably_runs_untrusted_code(body, provider_key_counts=False)` flags (built
   locally, runs its image's own command, and mounts the docker socket or a git credential), gets the
   same checks at `medium` under `probable-*` rule ids, declared as review signals
   (`surfacing_rule_prefixes`). The message says how to confirm it with the label. The helper's third
   signal, an LLM-provider key in `environment:`, is off here: the key would be both the evidence and
   the finding. With it on, the flagship's ordinary FastAPI `agent-api` (built locally, holds
   `OPENROUTER_API_KEY`) read as a probable runner and drew 13 medium findings; with it off, none.
6. **Aliases.** A proven or probable runner whose block uses a YAML alias (`environment: *env`, `<<: *common`)
   gets one `low` review finding (`unread-alias`): the readers do not resolve aliases, so a clean
   result there would claim a check that did not happen. Only an alias that can put a variable in the
   environment counts: one under `environment:` or `env_file:`, or a `<<:` merge key. An alias on any
   other key (`logging: *default-logging`, the flagship's socket proxy) cannot, and is ignored. Which
   key owns a line is decided by `_service_key_block`'s rule, the one the env readers use (a
   same-indent `- item` list stays under its key), and a test pins that the two agree. An
   aliased `env_file:` value is reported here, not as an `env-file` path.
7. Opt-out: `# security: allow-runner-secret-in-env` anywhere in the compose file (file-scoped,
   comment only).
8. Rules: `interpolated-secret` and `env-file` (high), `probable-interpolated-secret` and
   `probable-env-file` (medium), `unread-alias` (low). Standards `OWASP-LLM:LLM06`, `CWE-522`.

## When NOT to flag

- The service is not a runner, proven or probable. Passing secrets with `${VAR}` and `env_file:` is
  the recommended practice for an ordinary service.
- The value is a literal: `compose-credential-env-literal` owns it.
- The name sizes, times or locates a credential rather than holding one: one of its `_`-separated
  words is `TOKENS`, `TTL`, `TIMEOUT(S)`, `EXPIRE`/`EXPIRES`/`EXPIRED`/`EXPIRY`/`EXPIRATION`,
  `SECONDS`/`MINUTES`/`HOURS`/`DAYS`/`MS`, `LIMIT(S)`, `SIZE(S)`, `LENGTH` or `COUNT(S)`, it has
  `MAX_AGE`, or its last word is `HEADER`, `PATH`, `DIR`, `URL`, `URI`, `ENDPOINT`, `NAME` or `TYPE`
  (`MAX_TOKENS`, `PASSWORD_MIN_LENGTH`, `CREDENTIALS_PATH`, `ACCESS_TOKEN_EXPIRES_IN`). Whole words
  only: `SETTLE_API_KEY` and `AWS_MSK_SECRET` still fire. The literal guard tells a quantity apart by
  its value; an interpolated value cannot be read.
- The name ends `_FILE` or is a flag (`ALLOW_EMPTY_`, `RANDOM_`), per `is_secret_env_name`.
- An empty value (`KEY: ""`, `- KEY=`).
- A dev compose file, or a file carrying the pragma.
- **Socket proxies are not probable runners** (since #1286): a service whose Dockerfile's last stage is
  `FROM` a `DOCKER_SOCKET_PROXY_IMAGES` image (Tecnativa, linuxserver, wollomatic) is not read as a
  probable runner even though it mounts the docker socket, because a socket proxy mounts it for its
  clients. `test_a_socket_proxy_build_is_not_a_probable_runner` pins both directions.

## Tests

| Test | What it checks |
|---|---|
| `test_archon_env_file_fires_high_and_names_the_build_reason` | Positive (**verified_by**): ITMC's Archon shape fires `env-file` HIGH on `app`, quotes the OCI-label reason; postgres stays silent. |
| `test_secret_supplied_at_run_time_fires_high` | Positive: `${VAR}`, `$VAR`, `${VAR:-}`, `${VAR:?msg}`, quoted, bare `KEY:`, `- KEY`, `- KEY=${VAR}`, quoted list entry. |
| `test_flow_environment_fires` | Positive: flow-mapping `environment:`. |
| `test_multi_service_only_the_runner_fires` | Runner gate in a two-service file: only the labelled runner fires. |
| `test_env_file_list_forms_fire_once_per_file` | Positive: block list and long `- path:` form, one finding per file. |
| `test_a_known_runner_image_fires_without_a_label` | Positive: the runner-image path of the marker. |
| `test_probable_runner_fires_medium_as_a_review_signal` | Probable tier: medium, `_is_review_finding` true, the label hint present. |
| `test_a_plain_locally_built_service_is_not_a_probable_runner` | FP-bait: built locally with secrets, nothing runner-shaped. |
| `test_a_locally_built_llm_app_is_not_a_probable_runner_here` | FP-bait: the flagship shape, a provider key is not runner evidence for this rule. |
| `test_a_mount_still_makes_a_provider_key_holder_probable` | Narrowing check: the docker-socket and git-credential signals still fire. |
| `test_a_non_runner_with_secrets_is_silent` | FP-bait: the runner gate. |
| `test_names_and_values_that_are_not_a_secret_are_silent` | FP-bait: quantity, locator, `_FILE` and non-secret names; empty values. |
| `test_a_literal_is_left_to_the_literal_guard` | Border FP-bait: silent on literals, and the literal guard still fires on the same file. |
| `test_commented_out_env_file_is_silent` / `test_dev_compose_file_is_skipped` | Comments and dev files. |
| `test_pragma_silences_the_file_and_a_quoted_one_does_not` | The opt-out works as a comment only. |
| `test_an_aliased_runner_block_is_reported_as_unread` / `test_an_aliased_probable_runner_block_is_reported_as_unread` / `test_an_alias_on_a_non_runner_is_silent` | The alias rule on both tiers, and its gate. |
| `test_every_alias_that_can_reach_the_environment_is_reported` / `test_an_alias_that_cannot_reach_the_environment_is_silent` | The alias filter in both directions (merge key, merged or aliased env entries, aliased `env_file:`; `logging:`/`deploy:` aliases silent). |
| `test_alias_ownership_agrees_with_the_env_readers` | Invariant: the alias filter's line ownership equals `_service_key_block`'s for `environment:`/`env_file:` across six layouts. |
| `test_a_secret_whose_name_only_contains_an_exempt_fragment_still_fires` | Narrowing check: the name exemptions match whole words (`SETTLE_API_KEY`, `AWS_MSK_SECRET` fire). |

## Known bypasses

- **Whatever the runner marker misses.** It is a lower bound: a runner it does not recognise (no
  label, an unknown image, a build it cannot follow) gets no finding unless the probable tier
  catches it. That includes a label, image or command a service inherits through a `<<:` merge key
  or `extends:`: the marker reads only the service's own lines, so no `unread-alias` finding is made
  either (one for every aliased service would fire on the common `<<: *default-logging`). Add
  `agentsec.runner: "true"` to a runner's own labels to make the gate explicit.
- **A secret under a name the vocabulary does not know** (`SIGNING_MATERIAL`), or a credential in a
  name the exemptions drop (`ADMIN_TOKEN_PATH` that actually holds a token).
- **A runner on a probable-only service whose key arrives only through `env_file:`.** The probable
  tier does not read the file, so ITMC's shape without the OCI label and with no socket or git mount
  reads as nothing.
- **An unlabelled agent server whose only runner-shaped trait is an LLM-provider key.** The probable
  tier's provider-key signal is off for this rule (see Detection design, step 5), so it is silent
  unless the service is labelled, uses a known image or build, or mounts the socket or a git credential.
- **Kubernetes, Nomad, plain `docker run`:** Compose only.

## What this guard does NOT prove

A finding does not prove the variable holds a live secret (an `env_file:` may be empty), and a silent
guard does not prove the runner's environment is clean: secrets can arrive through the image itself,
a mounted file or a Compose `secrets:` entry (both RT003, `runner-credential-file-mount`), or a
network call to a neighbouring service (RT005, `runner-shared-network-datastore`).

# Citations

[1] GitHub issue #1195, "Guard idea: agent runtime posture" (Søren Isaksen, ITMC Ltd), and ITMC's
    field report of 2026-12-18 on Archon.
[2] `coleam00/Archon` `docker-compose.yml` and `Dockerfile`, default branch `dev`, read 2026-12-21.
[3] agentsec checklist item `4-agent-runner-secret-in-env` (§4).
[4] CWE-522.
[5] OWASP Top 10 for LLM Applications 2025, LLM06 Excessive Agency.
