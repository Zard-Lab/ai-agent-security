---
type: Guard
title: "langflow-auto-login-enabled"
description: "Langflow deployed with LANGFLOW_AUTO_LOGIN=true, so the instance signs every visitor in as superuser with no authentication."
timestamp: "2026-12-03T00:00:00Z"
guard_id: "langflow-auto-login-enabled"
checklist_section: ["2b"]
standards: ["OWASP:A07", "CWE-306"]
---

# Langflow deployed with auto-login enabled

_Author - 2026-12-03_

---

## The threat

Langflow's official packages and Docker images default `LANGFLOW_AUTO_LOGIN` to off (since 1.13). With
`LANGFLOW_AUTO_LOGIN=true` the visual editor signs every visitor in automatically as the configured
superuser. Anyone who can reach the port can read and edit flows (and the credentials they hold) and
run components, which execute code. With `LANGFLOW_SKIP_AUTH_AUTO_LOGIN=true` as well, unauthenticated
management API requests also run as the superuser. Source: Langflow documentation, "API keys and
authentication". CWE-306 (Missing Authentication for Critical Function), OWASP:A07.

## Detection design

1. `applies()`: always true (the guard only reads files that mention `LANGFLOW_`).
2. Scanned: compose files (per service), other YAML (Kubernetes manifests, Helm values), Dockerfiles
   (`ENV` in both forms, continuation lines joined), `.env*` files. Comments are stripped first.
3. Fires only on an explicit `true` (case-insensitive, optionally quoted): `NAME=true`, `NAME: true`,
   Dockerfile `ENV NAME true`, and the Kubernetes `name:` / `value:` pair.
4. Rules: `auto-login-enabled` is HIGH when the compose service publishes a port with no loopback host
   address (short syntax, long syntax `host_ip:`, flow list), otherwise MEDIUM.
   `auto-login-enabled-in-template` is LOW and a review signal, for `*.example`, `*.sample`,
   `*.template` and `*.dist` files: the file runs nothing, but a template is copied into real
   deployments, which is how the value spreads.
5. `LANGFLOW_SKIP_AUTH_AUTO_LOGIN=true` is mentioned in the message when set in the same scope. On its
   own it is silent: the documentation says it only applies when auto-login is on.
6. Pragma: `# security: allow-langflow-auto-login` anywhere in the file (file scope).

## When NOT to flag

An absent variable (the safe default); `false`; a commented line; a value that is a variable reference
or interpolation (`${LANGFLOW_AUTO_LOGIN:-true}`); local-development compose files (`*.dev.yml`); test,
example and fixture paths.

## Not built

A `LANGFLOW_SUPERUSER_PASSWORD` set to the literal `langflow` was considered and dropped: the
authentication page documents `langflow` as the default superuser USERNAME and says the password must
be set before startup, but does not state a default password literal, so there is nothing verified to
match.

## Tests

`tests/guards/test_langflow_auto_login_enabled.py`: compose list and mapping forms with every true
spelling, port exposure variants, another service's port, SKIP_AUTH handling, the silent set (false,
absent, references, comments), dev and test paths, pragma as comment versus string, Dockerfile forms,
env files, the template rule, Kubernetes and Helm.

## Known bypasses

Settings supplied through an `env_file:` the guard is not shown, a CLI `--env-file`, a secret store, or
a Helm sub-chart default. Long-syntax `ports` entries that interpolate the host address.

## What this guard does NOT prove

A silent guard does not prove authentication is on; it proves no scanned file sets the variable to `true`.

## Checklist mapping

`2b-langflow-auto-login-disabled` (section 2b, partial).

## Standards

- OWASP:A07 (Identification and Authentication Failures)
- CWE-306 (Missing Authentication for Critical Function)

## Related guards

- `default-service-credential`: factory-default credentials of other services in the same compose stacks.
- `compose-db-port-exposed`: the same non-loopback port-publish reasoning.

# Citations

[1] agentsec checklist item `2b-langflow-auto-login-disabled` (section 2b)
[2] Langflow documentation, "API keys and authentication"
[3] OWASP:A07, CWE-306
