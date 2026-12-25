---
type: Guard
title: "dockerfile-credential-in-instruction"
description: "Dockerfile instruction embeds a plaintext credential."
timestamp: "2026-11-04T00:00:00Z"
guard_id: "dockerfile-credential-in-instruction"
checklist_section: ["1"]
standards: ["OWASP:A02", "CWE-798"]
---

# Dockerfile instruction embeds a plaintext credential

_Author — 2026-11-04_

---

## The threat

**CWE-798 (Use of Hard-coded Credentials), OWASP:A02 (Cryptographic Failures).** A credential
passed as a CLI flag or embedded in a probe command is captured in the image's build history
(`docker history`), build logs, and — for `HEALTHCHECK` — in `docker inspect` output for the
life of the running container. **Who reaches it:** anyone with pull access to the image, read
access to the build log, or `docker inspect`/`docker history` access to a running container.
**With what privilege:** whatever the credential itself is scoped to — a registry account, an
internal API token. **To what effect:** registry account takeover (push a malicious image
under a trusted name) or lateral movement via the leaked API token.

Mined from `cr0hn/dockerfile-security`'s declarative rule catalog (`credentials.yaml`
cred-011, `core.yaml` core-010), cross-checked against agentsec's real guard source (
at research time): `build-secret`/`client-side-secret-literal`/`hardcoded-llm-provider-key` all match a
secret-shaped literal VALUE wherever it appears, but none scans specifically for a credential
passed as a `docker login` CLI flag or embedded in a `HEALTHCHECK` probe — two surfaces
confirmed uncovered by grep before building this guard.

## Why it's often introduced

A multi-stage build that needs to push an intermediate image, or a health probe hastily
protected with a shared token rather than left genuinely open internally:

```dockerfile
RUN docker login -u ci-bot -p "${REGISTRY_PASSWORD}"      # the shell substitutes the value into argv
HEALTHCHECK CMD curl -f "http://localhost/health?token=${HEALTH_TOKEN}" || exit 1
```

Both look "fine" because the value comes from a variable, not a literal — but the credential
still lands in the image's layer history / inspect output once the shell expands it, regardless
of where the value originally came from.

## Detection design

1. **`applies()` gate** — `"docker" in profile.features`.
2. **Files scanned** — every Dockerfile found by `iter_dockerfiles(root)`. Comment lines inside
   a backslash-continued instruction are dropped first, as Docker's own parser does
   (`drop_dockerfile_continuation_comments()`), then continuations are joined via
   `join_dockerfile_continuations()`. Line numbers are preserved.
3. **Pattern** — two independent checks:
   - `registry-auth-exposure`: a non-comment line with `docker login` plus a `-p` or
     `--password` flag taking a value (`--password-stdin`, the safe form, is excluded), or a
     `.dockerconfigjson` reference, or a `DOCKER_PASSWORD=<value>` assignment. The assignment
     check is skipped on an `ARG`/`ENV` line, because `build-secret/secret-build-arg` already
     owns secret-shaped ARG/ENV names and a second rule there would bypass a user's existing
     `build-secret` suppression. The other two checks still run on ARG/ENV lines, so
     `ENV DOCKER_CONFIG_FILE=/root/.dockerconfigjson` fires.
   - `healthcheck-credential`: a `HEALTHCHECK` instruction's argument containing a
     password/token/bearer/secret/apitoken/authentication/authorization-shaped value
     (`name[=:]value` or a `Bearer`/`Basic` + token-shaped string), a `-u user:pass` or
     `--user user:pass` pair, or a URL with `user:pass@` userinfo.
4. **Opt-out pragma** — `# security: allow-dockerfile-credential-in-instruction` anywhere in
   the file (whole-file reach) silences both rules. It is read from the file as written, so a
   pragma comment inside a continued `RUN` still counts.
5. **Severity / rules / standards** — both HIGH, `dockerfile-credential-in-instruction/
   registry-auth-exposure` and `dockerfile-credential-in-instruction/healthcheck-credential`,
   standards `["OWASP:A02", "CWE-798"]`.

## When NOT to flag

- `RUN docker login registry.example.com` with no `-p`/`--password` flag at all (interactive
  prompt, or a credential helper) — not flagged, no matching flag on the line.
- `docker login -u ci --password-stdin` — the recommended safe form; the value never reaches
  argv or build history. Not flagged.
- A commented-out line, including a comment inside a continued `RUN`. Not flagged.
- `ENV DOCKER_PASSWORD=...` — flagged by `build-secret/secret-build-arg` instead, not here.
- `HEALTHCHECK CMD curl -u admin http://...` (no password half) or `--user-agent probe:1`. Not
  flagged.
- `HEALTHCHECK CMD curl -f http://localhost/health || exit 1` — a plain, unauthenticated probe.
  Not flagged.
- A documented, reviewed local-dev-only health probe with a throwaway token: suppress with
  `# security: allow-dockerfile-credential-in-instruction`.

## Tests

| Test | What it checks |
|---|---|
| `test_registry_auth_exposure_fires` | `docker login -u ... -p ...` fires HIGH |
| `test_run_inline_password_assignment_still_fires` | `RUN DOCKER_PASSWORD=... ./deploy.sh` fires HIGH here and not in `build-secret` |
| `test_docker_password_env_is_build_secrets_job_not_this_guards` | `ENV DOCKER_PASSWORD=...` stays silent here; `build-secret` fires on it |
| `test_password_stdin_is_the_safe_form_and_stays_silent` | FP-bait: `docker login ... --password-stdin` stays silent |
| `test_long_password_flag_still_fires` | `--password <value>` and `--password=<value>` still fire |
| `test_commented_out_registry_login_stays_silent` | FP-bait: commented-out `docker login -p` / `DOCKER_PASSWORD=` lines stay silent |
| `test_comment_inside_a_continued_run_stays_silent` | FP-bait: a `# docker login -p ...` comment inside a continued `RUN` stays silent |
| `test_login_after_a_comment_in_a_continued_run_still_fires` | a `docker login -p` after such a comment still fires |
| `test_dockerconfigjson_on_an_env_line_still_fires` | `ENV X=/root/.dockerconfigjson` fires here and not in `build-secret` |
| `test_dockerconfigjson_reference_fires` | a `.dockerconfigjson` reference fires HIGH |
| `test_healthcheck_token_in_url_fires` | a `HEALTHCHECK` probe URL embedding `token=...` fires HIGH |
| `test_healthcheck_bearer_header_fires` | a `HEALTHCHECK` probe's `Authorization: Bearer ...` header fires HIGH |
| `test_healthcheck_basic_auth_pair_fires` | `-u user:pass`, `--user=user:pass`, a quoted `--user` pair, `http://user:pass@host` and `-u redis://user:pass@host` fire HIGH |
| `test_healthcheck_without_a_password_half_stays_silent` | FP-bait: `-u admin`, `--user-agent probe:1`, `host:port` URLs, `user@host` and a `-u redis://host:port` URL stay silent |
| `test_ordinary_docker_login_without_password_flag_silent` | FP-bait: `docker login` with no password flag stays silent |
| `test_ordinary_healthcheck_without_credential_silent` | FP-bait: a plain unauthenticated probe stays silent |
| `test_pragma_silences_both_rules` | the pragma silences both rules in one file |
| `test_applies_gate` | `docker` on, `python`-only off |

## Credential files baked into the image

Two more rules, adapted from Dockle's `credential.go` (which looks for credential-shaped files in a
BUILT image) to a Dockerfile read from source.

**`credential-file-copied`** (HIGH): a live `COPY`/`ADD` whose source is credential-shaped: `.env`
or `.env.<x>` (not `.example`, `.sample`, `.template`, `.dist`, `.defaults`, `.tpl`, `.in`), an SSH
private key (`id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`), `.netrc`, `.git-credentials`, `.pypirc`,
`.htpasswd`, `credentials.json`/`.yml`, Rails `master.key` or `secret_token.rb`, a `.ssh`, `.aws`,
`.docker`, `.kube` or `.gnupg` directory, or a keystore (`.jks`, `.keystore`, `.p12`, `.pfx`,
`.ovpn`, `.psafe3`, `.kdbx`). A glob that matches `.env` (`COPY .env* .`) counts as copying `.env`.
Both the shell and JSON forms are read; the destination is never read as a source. It fires only
when the file is one the repo keeps OUT of git: absent from the scanned tree (the build takes it
from a developer's disk) or listed in `.gitignore` (the root one, or one beside the Dockerfile). A
glob source is expanded against the tree, keeping only the credential-shaped matches: a committed,
non-ignored match is already public, so `COPY certs/*.jks` with a committed `certs/trust.jks` is
silent, while `COPY .env* ./` beside only a committed `.env.example` still fires. A copy the build's
`.dockerignore` excludes is silent too (the build fails on it rather than leak it). That check
matches the source's whole path from the context root, as Docker does: `.env` and `*.jks` leave
`config/.env` and `certs/a.jks` in the context, while `**/.env`, or `config` naming the directory,
leaves them out. It is silent too for a two-part template
name (`.env.local.example`) and an `ADD https://...` remote fetch. A credential-named file the repo commits on
purpose (a `.env.docker` of defaults, a Vite `.env.development`, a test fixture) is already
public in git, and a secret committed to git is the secret-scanning guards' finding. A
`COPY --from=<stage>` source always counts, since it lands in this stage's layer. `.pem`/`.key`
are not on the list: they are as often a public certificate, or a key the image is meant to serve,
as a leaked credential.

**`credential-file-in-build-context`** (MEDIUM): a whole-context `COPY . <dest>` / `ADD . <dest>`
in a stage a built image carries: the last stage, a dead-end stage that no later stage builds on
or copies from (a `test` or `dev` stage, there to be a `--target`), and any stage those are built
`FROM` by name. A builder stage a later stage only `COPY --from`s is not in the image, and
`COPY --from=<stage> .` copies that stage's root, not the context. This applies in a repo whose `.gitignore` keeps a credential-shaped
file out of git (so one sits on a developer's disk), where the build's ignore file does not exclude
it. The ignore file is the first of `<Dockerfile>.dockerignore` (BuildKit prefers it), a
`.dockerignore` beside the Dockerfile, and one at the repo root. For the top-level names this rule
checks, `.dockerignore` patterns are read the simple way (a leading `/` or `**/` and a trailing `/`
dropped, then glob-matched, last match wins, `!` re-includes). An image built from a
clean CI checkout does not carry the file; one built from a working copy and pushed does.

**Real-world check (2026-12-23).** The first 40 hits of a GitHub code search for `COPY .env` in
Dockerfiles, read by line only (whether each file is committed was not checked repo by repo): 7
copy a template (`.env.example`, `.env.template`, `.env.dist`), which the name list leaves silent;
about 10 copy an environment-named file (`.env.docker`, `.env.development`, `.env.prod`) that
such repos often commit, which the not-in-git condition decides; the rest copy a bare `.env` or
`.env.local`, the shape the rule is for. That spread is why the not-in-git condition exists.

| Test | What it checks |
|---|---|
| `test_credential_file_copied_fires` | `.env`, `.env.production`, `id_rsa`, a flagged `credentials.json`, the JSON form, a `.ssh` dir, `--from` a stage, a keystore, a credential among several sources fire HIGH at the line |
| `test_non_credential_copy_is_silent` | FP-bait: templates, a `.pub` key, ordinary files, a credential name only as the destination, a `.pem`, a comment, a BuildKit secret mount |
| `test_committed_credential_named_file_is_not_this_rules_job` / `test_credential_file_in_a_nested_service_dir_is_found_beside_its_dockerfile` | FP-bait: a committed, non-ignored `.env.docker` stays silent, beside a root or nested Dockerfile |
| `test_committed_but_gitignored_credential_file_still_fires` / `test_env_glob_copy_fires` | a gitignored file on disk and a `.env*` glob still fire |
| `test_credential_copy_honours_the_pragma` | the file pragma silences it |
| `test_context_copy_with_gitignored_env_and_no_dockerignore_fires` / `..._for_each_gitignored_credential_shape` | `COPY . .` with a gitignored `.env`, `.env*`, `*.jks`, `**/id_rsa`, `.env.local` and no `.dockerignore` fires MEDIUM |
| `test_context_copy_with_dockerignore_excluding_it_is_silent` | FP-bait: `.env`, `.env*`, `**/.env`, `/.env`, an allow-list `*` + `!src` |
| `test_context_copy_with_dockerignore_re_including_env_still_fires` / `..._missing_env_still_fires` | a `!.env` re-include, and a `.dockerignore` that lists `.env` but not `id_rsa`, still fire (naming only the leaked one) |
| `test_context_copy_silent_cases` / `test_context_copy_reads_the_dockerignore_beside_a_nested_dockerfile` | FP-bait: scoped copies, a `.gitignore` with no credential entry, a nested `.dockerignore` |
| `test_a_root_only_dockerignore_entry_does_not_cover_a_nested_copy` | `.env`, `id_rsa`, `*.jks` in `.dockerignore` leave `config/.env`, `keys/id_rsa`, `certs/a.jks` and `certs/*.jks` firing; `**/<name>` or the directory name silences them |
| `test_a_glob_that_matches_only_a_committed_template_still_fires` | `COPY .env* ./` beside only a committed `.env.example` (plain, and with `!.env.example`) fires |
| `test_a_dead_end_stage_is_a_build_target_and_still_fires` | a `test` stage nothing builds on fires; once a later stage copies from it, it is a builder and silent |

## Known bypasses

- **Credential delivered via a build secret mount or a credential helper** instead of a CLI
  flag or probe literal — the whole point of the remediation this guard recommends, and
  correctly invisible to it (no literal to match).
- **Indirect construction** — a token assembled via string concatenation or read from a file
  at build time rather than appearing as a literal flag value, is not tracked.
- **A probe command whose credential-shaped word is actually a path segment or parameter
  name with no real secret value** (e.g. `?has_token=true`) — the regex requires an `=`/`:`
  immediately followed by a non-whitespace value, which narrows this but does not eliminate
  every such case.

- **Credential files: a renamed copy.** `COPY secrets.txt /app/.env` (a credential named only as the
  destination) is not read, nor a file the `RUN` step fetches or writes itself.
- **Credential files: the build context is guessed, not read.** The ignore file and the not-in-git
  check look beside the Dockerfile and at the root, preferring the Dockerfile's folder; compose
  `build.context` and `docker build -f` are not read. So a `svc/Dockerfile` built with context `.`
  (which reads the root `.dockerignore`) is judged by `svc/.dockerignore` when one exists (a miss if
  only that one excludes `.env`), and one built with context `./svc` is judged with the root
  `.gitignore` as well, though root files are outside its context (a false positive).
- **A builder stage built as a target.** A stage a later stage copies from is read as a builder,
  so `FROM node AS dev / COPY . . / FROM node AS prod / COPY --from=dev ...` is silent, though a
  compose `target: dev` or `docker build --target dev` ships the dev stage with the context in it.
  A final stage built `FROM ${ARG}` that names an earlier stage is not followed either.
- **The two rules are not equally stage-aware.** `credential-file-copied` reads every stage, so a
  builder stage's `COPY .env` fires HIGH though the final image does not carry it (the file still
  sits in that stage's layer and the build cache); only the context rule follows the stages.
- **Glob sources walk the tree.** A glob source is expanded against the Dockerfile's folder and the
  root, so `COPY **/*.jks` walks the whole tree (vendored folders included) once per Dockerfile.
- **Shared ignore readers.** `git-in-docker` and this guard each have their own `.dockerignore`
  reader and broad-copy test; they may diverge until they share one in `guards/base.py`.

## What this guard does NOT prove

A silent guard does not mean the running container holds no credentials in its history or
inspect output — only that no `docker login` password flag (other than `--password-stdin`),
`.dockerconfigjson` reference, `DOCKER_PASSWORD=` assignment outside ARG/ENV, or
credential-shaped `HEALTHCHECK` argument appears in a live (non-comment) Dockerfile line.
A credential baked into the image's filesystem by a different mechanism (a `COPY`'d config
file, an `ENV`/`ARG` with a secret-shaped NAME — `build-secret`'s job — or a secret fetched at
runtime and logged) is out of this guard's scope.

# Citations

[1] agentsec checklist item `1-dockerfile-credential-in-instruction` (§1)
[2] OWASP:A02
[3] CWE-798
