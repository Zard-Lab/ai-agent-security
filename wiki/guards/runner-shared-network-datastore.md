---
type: Guard
title: "runner-shared-network-datastore"
description: "An agent runner shares a declared network or a network namespace with a datastore, a secret holder or another runner."
timestamp: "2026-12-21T12:00:00+00:00"
guard_id: "runner-shared-network-datastore"
checklist_section: ["4"]
standards: ["CWE-668", "OWASP-LLM:LLM06"]
---

# An agent runner shares a network with a datastore, a secret holder or another runner

_Author: Dean, 2026-12-21. Rule RT005 of the agent runtime posture set proposed by Søren Isaksen,
ITMC Ltd, on #1195; ITMC's field report on Archon is the case it was built against. Narrowed by
Marconi on #1195: a declared network only, and only a neighbour that is a datastore or holds secrets._

---

## The threat

An agent runner is a container that executes code it did not ship: a coding agent's tool calls, a
repository's build and test commands, scripts that arrive in a pull request. Every service on a
network with it is one connection away from that code. A prompt injection in an issue, or a malicious
PR, does not need to escape the container: it connects to the database next door (often with the
default password the compose file also sets), calls a neighbour's internal API that trusts its
network, or reaches another runner's workspace. CWE-668 (Exposure of Resource to Wrong Sphere),
OWASP-LLM:LLM06 (Excessive Agency).

## Why this guard fits the stack

Self-hosted agent servers ship as one compose project with everything on one network:

```yaml
services:
  app:                       # Archon's agent server, built locally
    build: .
    networks: [archon-network]
  postgres:
    image: postgres:17-alpine
    networks: [archon-network]
```

That is `coleam00/Archon`'s own `docker-compose.yml` (read 2026-12-21), the case ITMC reported: the
agent and its database share `archon-network`, so anything the agent runs can talk to postgres.
`compose-no-network-segmentation` does not see it, by design: the file does declare networks.

## Scope

| Topology | This guard | `compose-no-network-segmentation` |
|---|---|---|
| No service declares a network (everything on the implicit default) | silent | fires (once per file) |
| A runner and a datastore/secret holder/runner on a declared network | **fires** | silent |
| A runner and a datastore/secret holder/runner in one network namespace (`network_mode: service:<x>`) | **fires** (`shared-namespace`, high) | silent |
| A runner beside an ordinary service (a proxy without secrets, a frontend) | silent | silent |
| A runner and a datastore sharing only the implicit default, while a third service declares a network | silent (known gap) | silent |

One topology never carries both rule ids.

## Detection design

1. `applies()`: `"docker" in profile.features`. Scans `iter_compose_files`, skipping
   `is_dev_compose_file` files.
2. Each service is read once: its networks (`compose_service_networks`, which also yields the
   implicit `default` for a service with neither `networks:` nor `network_mode:`), whether it has its
   own `networks:` key, its runner status, and why a runner beside it would matter.
3. Runner status: `compose_service_runs_untrusted_code(body, compose_file=..., root=...)` (proven), else
   `compose_service_probably_runs_untrusted_code(body, provider_key_counts=False, compose_file=...,
   root=...)` (probable). Their reasons are quoted in every finding.
4. A neighbour matters when it is a runner (proven or probable), a datastore
   (`compose_service_datastore`, read from `image:`), or holds secrets: a secret-named variable in
   `environment:` with a value (literal, interpolated or from the shell), named by RT002's rule
   (`is_secret_env_name` minus the quantity and locator names, so `MAX_TOKENS` is not a secret), or
   an `env_file:`.
5. For each runner and each network it joins, the guard collects the neighbours that matter on that
   network. The network must be **declared**: listed in the runner's or the neighbour's own
   `networks:`. Sharing only Compose's implicit `default` is the segmentation guard's case. One
   finding per runner per network, naming the neighbours, anchored on the runner's own line for
   that network (its service line when it is on `default` implicitly).
   A finding names at most five neighbours, one of each kind in turn: a proven runner first (it
   sets the severity), then a datastore, a secret holder and a probable runner, so a crowd of
   runners never hides the database. Then it
   counts the rest (`; and 995 more`). The same cap applies to `shared-namespace` (step 7).
   Naming every one made the report grow with the square of the service count: 1,000 labelled
   services on one namespace gave 86 MB of finding text.
6. **Severity.** A proven runner beside a proven runner: `high` (the multi-tenant case). A proven
   runner otherwise: `medium`. A probable runner (`probable-shared-network`, a review signal):
   `medium` beside a proven runner, else `low`. Two runners each get a finding, from their own side.
7. **Shared namespaces.** `network_mode: service:<x>` puts a service inside x's network namespace:
   the two share one localhost, so the runner reaches every port the other listens on, including
   one bound to 127.0.0.1, and the official postgres image trusts localhost connections without a
   password. That needs no network reasoning and is stronger than a shared network. Each service's
   own `network_mode:` is read (quoted or not, a trailing comment ignored), and its chain of joins
   is followed to the service whose namespace it ends in (a cycle stops where it closes). Services
   whose chains end at the same service share one namespace, so a **proven** runner fires whichever
   side joins: the runner in a datastore's namespace (`service:db`), a datastore in the runner's
   (`service:agent`, the reverse direction), or both in a third service's. One `shared-namespace`
   finding per runner, **high** whatever the neighbour, naming the neighbours that matter (step 4)
   and the `network_mode:` that joins it, anchored on the runner's `network_mode:` line (its service
   line when only the neighbour joins). `container:<x>` names a container, not a compose service, so
   it is matched to the service whose `container_name:` is x; with no such service it names a
   container outside the file and is not followed. `host`, `bridge` and `none` join no service.
8. **Socket proxies are not probable runners.** The probable tier's docker-socket signal would read
   every locally built socket proxy as a runner, and a socket proxy shares a network with its client
   by design. Given the compose file, `compose_service_probably_runs_untrusted_code` now reads the
   build's Dockerfile and returns `None` when its LAST stage (the shipped image) is `FROM` a
   `DOCKER_SOCKET_PROXY_IMAGES` image (Tecnativa, linuxserver, wollomatic). A proxy used only as an
   earlier build stage does not count. This is shared: RT002 and RT003 pass the compose file too.
   It cleared the flagship's hardened `docker-proxy` (built FROM `tecnativa/docker-socket-proxy`, on
   an internal network with `agent-api`), the one finding this guard drew on the flagship before it.
9. **Aliases.** When any service in the file takes `networks:` from a YAML alias, or has a `<<:` merge
   key, each runner gets one `low` `unread-alias` review finding: who shares a network with it was not
   fully read. An alias on another key (`logging: *default-logging`) cannot change the networks and is
   ignored. Likewise, when any service names a network through interpolation (`${NET:-backend}`,
   `${COMPOSE_PROJECT_NAME}_net`), which `compose_service_networks` cannot read, each runner gets one
   `low` `unread-network-name` review finding pointing at `docker compose config`, rather than a clean
   result over networks that were never read.
10. Opt-out: `# security: allow-runner-shared-network-datastore` anywhere in the compose file
   (file-scoped, comment only).
11. Rules: `shared-network` (high or medium), `shared-namespace` (high), `probable-shared-network`
    (medium or low), `unread-alias` and `unread-network-name` (low). Standards `OWASP-LLM:LLM06`, `CWE-668`.

## When NOT to flag

- The service is not a runner, proven or probable. An app beside its own database is the normal case.
- The neighbour is neither a runner, a datastore nor a secret holder: a reverse proxy without secrets,
  a static frontend, a service whose only "secret" names size or time a credential (`MAX_TOKENS`) or
  whose secret-named value is empty.
- They share only the implicit `default` network.
- The neighbour uses `network_mode:` (host, none, or `service:x` naming a service other than the
  runner's namespace) and no `networks:`: it joins no project network and shares no namespace with
  the runner.
- The runner's `network_mode:` is `host`, `bridge` or `none`, or `service:`/`container:` names a
  service that is neither a datastore, a secret holder nor a runner (a plain `web`), or one that is
  not in the file.
- A non-runner shares a namespace with a datastore (an app in its database's namespace).
- The runner is a socket proxy built `FROM` a known socket-proxy image.
- A dev compose file, or a file carrying the pragma.

## Tests

| Test | What it checks |
|---|---|
| `test_archon_runner_beside_postgres_fires_medium_once_naming_every_neighbour` | Positive (**verified_by**): ITMC's Archon shape, one MEDIUM on `app`'s network line naming postgres, caddy and auth-service, quoting the OCI-label reason. |
| `test_a_runner_beside_a_datastore_or_secret_holder_fires_medium` | Positive: postgres, redis, qdrant, an interpolated and a shell-supplied secret, an `env_file:`. |
| `test_two_runners_on_one_network_fire_high_on_each` | Positive: the multi-tenant case, HIGH from each side. |
| `test_one_finding_per_shared_network` / `test_network_syntax_forms_fire` | One finding per network; list, flow, mapping, `aliases:` and same-indent forms. |
| `test_a_network_declared_only_by_the_neighbour_counts` | A neighbour joining `default` by name makes it declared. |
| `test_probable_runner_fires_one_step_lower_as_a_review_signal` / `test_a_probable_runner_beside_a_proven_one_is_medium` | The probable tier, capped and surfaced. |
| `test_only_the_implicit_default_network_is_left_to_the_segmentation_guard` | Border: silent where the segmentation guard fires (asserted on both). |
| `test_implicit_default_sharing_beside_a_declared_network_elsewhere_is_silent` | Narrowing pinned: implicit-only sharing is not a declared network. |
| `test_a_neighbour_that_does_not_matter_or_is_not_on_the_network_is_silent` | FP-bait: a frontend, quantity-named and empty secrets, a commented secret, another network, `network_mode: host`, a commented network entry. |
| `test_a_non_runner_beside_a_datastore_is_silent` | The runner gate. |
| `test_a_locally_built_llm_app_beside_its_database_is_not_a_runner_here` | FP-bait: the provider-key signal stays off. |
| `test_a_locally_built_socket_proxy_is_not_a_runner_here` | FP-bait: the flagship's docker-proxy shape; and the same service built FROM anything else still fires (narrowing check). |
| `test_an_alias_that_can_change_the_networks_is_reported_as_unread` / `test_an_alias_that_cannot_change_the_networks_is_silent` / `test_an_alias_without_a_runner_is_silent` | The alias rule in both directions, on the runner and on a neighbour. |
| `test_an_interpolated_network_name_is_reported_as_unread` / `test_an_interpolated_network_name_without_a_runner_is_silent` / `test_plain_network_names_draw_no_unread_finding` | `${...}` network names give an `unread-network-name` finding on both sides and three syntaxes; no runner, or interpolation outside `networks:`, gives none. |
| `test_a_runner_in_a_datastores_namespace_fires_high` | Positive: `network_mode: service:db` on a proven runner, double-quoted, unquoted, single-quoted and with a trailing comment; HIGH on the `network_mode:` line. |
| `test_a_runner_in_a_secret_holders_or_runners_namespace_fires_high` | Positive: redis, an interpolated secret, an `env_file:`, another runner. |
| `test_a_datastore_in_a_runners_namespace_fires_on_the_runner` / `test_a_runner_and_a_datastore_in_a_third_services_namespace_fire` | The reverse direction and the sibling case. |
| `test_container_mode_resolves_through_container_name` | `container:<x>` matched through `container_name:`; a bare service name under `container:` is not followed. |
| `test_a_namespace_that_holds_nothing_or_is_not_a_service_is_silent` | FP-bait: a plain `web` namespace, a non-runner in the database's namespace (both directions), `host`/`bridge`/`none`, a missing service, a commented-out `network_mode:`. |
| `test_a_namespace_cycle_does_not_hang_or_fire` / `test_the_pragma_silences_the_namespace_rule` | A `service:` cycle terminates; the file pragma covers the new rule. |
| `test_dev_compose_file_is_skipped` / `test_pragma_silences_the_file_and_a_quoted_one_does_not` / `test_applies_only_with_docker` | Dev files, the opt-out as a comment only, the gate. |

`tests/test_agent_runner_marker.py` covers the socket-proxy narrowing of the shared helper in both
directions (proxy bases, including after a build stage, read `None`; a Python base, a proxy-like stage
name, a "proxy" image name, a commented-out proxy `FROM` and a proxy used only as a build stage stay
probable). `test_a_socket_proxy_build_is_not_a_probable_runner` in the RT002 and RT003 test files
pins the same narrowing through those guards.

## Known bypasses

- **Whatever the runner marker misses** (see `runner-secret-in-env`): label a runner
  `agentsec.runner: "true"` to make the gate explicit.
- **Implicit `default` sharing in a file that declares networks elsewhere.** If a third service
  declares a network, the segmentation guard reads the file as segmented, and this guard ignores the
  implicit `default` the runner and the database still share. Marconi's "declared network" narrowing.
- **Cross-file and external networks.** Only one compose file is read at a time; a runner joining an
  `external: true` network another project's database is on is not seen.
- **`network_mode: host` on the runner.** Sharing the host's namespace is stronger than sharing a
  network, but it is `docker-privileged-flags`' case, and this guard is silent.
- **Namespace edges.** A probable runner in a shared namespace draws nothing (label it
  `agentsec.runner: "true"`). `container:<x>` naming a compose-generated container name
  (`<project>-db-1`) rather than a `container_name:` is not followed. A `network_mode:` given through
  interpolation (`service:${DB}`) or a YAML alias is not read, and neither are the networks a runner
  inherits from the service whose namespace it joins (a runner in `web`'s namespace, with `web` on a
  network beside postgres, reaches postgres and is not reported).
- **A neighbour whose image, secrets or networks come from `extends:` or a `<<:` merge key.** A merge
  key gets an `unread-alias` finding; `extends:` does not.
- **A datastore image not in `DATASTORE_IMAGE_NAMES`**, or one built locally (`build:` with no
  datastore `image:`), and a secret holder whose secrets arrive only through a mounted file.
- **A socket proxy whose base image is not in `DOCKER_SOCKET_PROXY_IMAGES`** still reads as a
  probable runner (a LOW review finding); one named through a build `ARG` is not resolved. So does any
  other locally built service that mounts the socket to watch containers (a rebuilt `nginx-proxy` or
  Traefik): those are not socket proxies, and the list is matched by exact repository, never by a
  "proxy" substring. A last stage `FROM` an earlier stage's alias is not resolved either.

## What this guard does NOT prove

A finding does not prove the runner can authenticate to the neighbour (the database may require a
password the runner does not hold), and a silent guard does not prove the runner is isolated: it may
reach the neighbour through a published port on the host, or hold the neighbour's credentials in its
own environment (RT002, `runner-secret-in-env`).

# Citations

[1] GitHub issue #1195, "Guard idea: agent runtime posture" (Søren Isaksen, ITMC Ltd), ITMC's field
    report of 2026-12-18 on Archon, and the maintainers' narrowing comments of 2026-11-20 and
    2026-11-23.
[2] `coleam00/Archon` `docker-compose.yml` and `Dockerfile`, default branch `dev`, read 2026-12-21.
[3] agentsec checklist item `4-agent-runner-shared-network` (§4). The operational check
    `6c-network-segmentation` ("DB reachable only from the API container") stays manual.
[4] CWE-668.
[5] OWASP Top 10 for LLM Applications 2025, LLM06 Excessive Agency.
