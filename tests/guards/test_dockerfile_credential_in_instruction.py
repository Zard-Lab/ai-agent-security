from __future__ import annotations

import pytest

from agentsec.guards.build_secret import BuildSecretGuard
from agentsec.guards.dockerfile_credential_in_instruction import DockerfileCredentialInInstructionGuard
from tests.guards._common import *  # noqa: F401,F403


def test_registry_auth_exposure_fires(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM debian:bookworm-slim\nRUN docker login -u admin -p hunter2hunter2\n", encoding="utf-8"
    )
    profile = mkprofile(tmp_path, features={"docker"})
    findings = DockerfileCredentialInInstructionGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "dockerfile-credential-in-instruction/registry-auth-exposure"
    assert findings[0].severity == "high"
    assert findings[0].check_id == "dockerfile-credential-in-instruction"


def test_docker_password_env_is_build_secrets_job_not_this_guards(tmp_path: Path) -> None:
    # FP-bait: an `ENV DOCKER_PASSWORD=...` assignment is already `build-secret/secret-build-arg`'s
    # job (any secret-shaped ARG/ENV name, PASSWORD included) — this guard staying silent on it
    # is deliberate, not a miss. Firing a second rule on the same line under a different id would
    # let it bypass a user's existing `build-secret` suppression for that line (Dean's review,
    # review). Both guards run against the same fixture to prove the line is covered, just by
    # the other guard.
    (tmp_path / "Dockerfile").write_text(
        "FROM debian:bookworm-slim\nENV DOCKER_PASSWORD=hunter2hunter2\n", encoding="utf-8"
    )
    profile = mkprofile(tmp_path, features={"docker"})
    assert DockerfileCredentialInInstructionGuard().run(tmp_path, profile) == []
    build_secret_findings = BuildSecretGuard().run(tmp_path, profile)
    assert len(build_secret_findings) == 1
    assert build_secret_findings[0].rule == "build-secret/secret-build-arg"


def test_run_inline_password_assignment_still_fires(tmp_path: Path) -> None:
    # A RUN-prefixed inline env assignment (`RUN DOCKER_PASSWORD=x ./deploy.sh`) is NOT an
    # ARG/ENV instruction, so build-secret's `_DOCKER_ARG_ENV` (anchored on the instruction
    # keyword) never sees it — this guard still needs to catch it directly, no duplication.
    (tmp_path / "Dockerfile").write_text(
        "FROM debian:bookworm-slim\nRUN DOCKER_PASSWORD=hunter2hunter2 ./deploy.sh\n", encoding="utf-8"
    )
    profile = mkprofile(tmp_path, features={"docker"})
    findings = DockerfileCredentialInInstructionGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "dockerfile-credential-in-instruction/registry-auth-exposure"
    assert BuildSecretGuard().run(tmp_path, profile) == []


def test_dockerconfigjson_reference_fires(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM debian:bookworm-slim\nRUN cat /kaniko/.dockerconfigjson\n", encoding="utf-8"
    )
    profile = mkprofile(tmp_path, features={"docker"})
    findings = DockerfileCredentialInInstructionGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "dockerfile-credential-in-instruction/registry-auth-exposure"


def test_healthcheck_token_in_url_fires(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM debian:bookworm-slim\n"
        'HEALTHCHECK --interval=5m CMD curl -f "http://localhost/health?token=abc123" || exit 1\n',
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"docker"})
    findings = DockerfileCredentialInInstructionGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "dockerfile-credential-in-instruction/healthcheck-credential"


def test_healthcheck_bearer_header_fires(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM debian:bookworm-slim\n"
        'HEALTHCHECK CMD curl -f http://localhost/ -H "Authorization: Bearer abcdef12345678" || exit 1\n',
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"docker"})
    findings = DockerfileCredentialInInstructionGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "dockerfile-credential-in-instruction/healthcheck-credential"


def test_password_stdin_is_the_safe_form_and_stays_silent(tmp_path: Path) -> None:
    # FP-bait: `--password-stdin` reads the value from stdin, never argv/build history — the
    # documented-recommended safe form (Dean's review). Must not fire.
    (tmp_path / "Dockerfile").write_text(
        "FROM debian:bookworm-slim\n"
        "RUN --mount=type=secret,id=registry_pw cat /run/secrets/registry_pw | "
        "docker login -u admin --password-stdin registry.example.com\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"docker"})
    assert DockerfileCredentialInInstructionGuard().run(tmp_path, profile) == []


def test_commented_out_registry_login_stays_silent(tmp_path: Path) -> None:
    # FP-bait: a commented-out instruction is not a real finding (Dean's review) —
    # unlike healthcheck-credential and dangerous-chmod/insecure-run-flag, this rule isn't
    # anchored to an instruction keyword at the start of the line, so it needs its own check.
    (tmp_path / "Dockerfile").write_text(
        "FROM debian:bookworm-slim\n"
        "# RUN docker login -u admin -p hunter2hunter2\n"
        "# DOCKER_PASSWORD=hunter2hunter2\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"docker"})
    assert DockerfileCredentialInInstructionGuard().run(tmp_path, profile) == []


def test_ordinary_docker_login_without_password_flag_silent(tmp_path: Path) -> None:
    # FP-bait: `docker login` with no -p/--password flag at all (interactive prompt, or a
    # credential helper) must not fire.
    (tmp_path / "Dockerfile").write_text(
        "FROM debian:bookworm-slim\nRUN docker login registry.example.com\n", encoding="utf-8"
    )
    profile = mkprofile(tmp_path, features={"docker"})
    assert DockerfileCredentialInInstructionGuard().run(tmp_path, profile) == []


def test_ordinary_healthcheck_without_credential_silent(tmp_path: Path) -> None:
    # FP-bait: a plain, unauthenticated health endpoint must not fire.
    (tmp_path / "Dockerfile").write_text(
        "FROM debian:bookworm-slim\nHEALTHCHECK CMD curl -f http://localhost/health || exit 1\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"docker"})
    assert DockerfileCredentialInInstructionGuard().run(tmp_path, profile) == []


def test_pragma_silences_both_rules(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM debian:bookworm-slim\n"
        "# security: allow-dockerfile-credential-in-instruction\n"
        "RUN docker login -u admin -p hunter2hunter2\n"
        'HEALTHCHECK CMD curl -f "http://localhost/health?token=abc123" || exit 1\n',
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"docker"})
    assert DockerfileCredentialInInstructionGuard().run(tmp_path, profile) == []


def test_applies_gate(tmp_path: Path) -> None:
    assert DockerfileCredentialInInstructionGuard().applies(mkprofile(tmp_path, features={"docker"})) is True
    assert DockerfileCredentialInInstructionGuard().applies(mkprofile(tmp_path, features={"python"})) is False


def _registry_rules(tmp_path: Path, body: str) -> list[str]:
    (tmp_path / "Dockerfile").write_text("FROM debian:bookworm-slim\n" + body, encoding="utf-8")
    findings = DockerfileCredentialInInstructionGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))
    return [f.rule for f in findings]


@pytest.mark.parametrize(
    "line",
    [
        "RUN docker login -u admin --password hunter2hunter2\n",
        "RUN docker login -u admin --password=hunter2hunter2\n",
    ],
)
def test_long_password_flag_still_fires(tmp_path: Path, line: str) -> None:
    # Pins the `(?!-stdin\b)` narrowing's traded direction: the long flag with a value still fires.
    assert _registry_rules(tmp_path, line) == ["dockerfile-credential-in-instruction/registry-auth-exposure"]


def test_dockerconfigjson_on_an_env_line_still_fires(tmp_path: Path) -> None:
    # The ARG/ENV skip covers only the `DOCKER_PASSWORD=` assignment (build-secret's job, keyed on
    # the NAME). A `.dockerconfigjson` value under an innocuous name is not build-secret's, so it
    # must still fire here, and build-secret must stay silent on it (no double report).
    (tmp_path / "Dockerfile").write_text(
        "FROM debian:bookworm-slim\nENV DOCKER_CONFIG_FILE=/root/.dockerconfigjson\n", encoding="utf-8"
    )
    profile = mkprofile(tmp_path, features={"docker"})
    findings = DockerfileCredentialInInstructionGuard().run(tmp_path, profile)
    assert [f.rule for f in findings] == ["dockerfile-credential-in-instruction/registry-auth-exposure"]
    assert BuildSecretGuard().run(tmp_path, profile) == []


def test_comment_inside_a_continued_run_stays_silent(tmp_path: Path) -> None:
    # Docker drops a comment line inside a continued instruction; it must not be folded in as live.
    body = "RUN docker build . \\\n    # docker login -p hunter2hunter2\n    && true\n"
    assert _registry_rules(tmp_path, body) == []


def test_login_after_a_comment_in_a_continued_run_still_fires(tmp_path: Path) -> None:
    # The narrowing's traded direction: the fold continues past the dropped comment.
    body = "RUN apt-get update \\\n    # log in to push\n    && docker login -u ci -p hunter2hunter2\n"
    assert _registry_rules(tmp_path, body) == ["dockerfile-credential-in-instruction/registry-auth-exposure"]


@pytest.mark.parametrize(
    "probe",
    [
        "curl -f -u admin:hunter2 http://localhost/",
        "curl -f --user=admin:hunter2 http://localhost/",
        'curl -f --user "admin:hunter2" http://localhost/',
        "curl -f http://admin:hunter2@localhost:8080/health",
        "redis-cli -u redis://default:hunter2@localhost:6379 ping",
    ],
)
def test_healthcheck_basic_auth_pair_fires(tmp_path: Path, probe: str) -> None:
    rules = _registry_rules(tmp_path, f"HEALTHCHECK CMD {probe} || exit 1\n")
    assert rules == ["dockerfile-credential-in-instruction/healthcheck-credential"]


@pytest.mark.parametrize(
    "probe",
    [
        "curl -f -u admin http://localhost/",
        "curl -f --user-agent probe:1 http://localhost/",
        "curl -f http://localhost:8080/health",
        "curl -f http://probe@localhost/health",
        "wget -q -O- http://[::1]:8080/health",
        "redis-cli -u redis://localhost:6379 ping",
        "redis-cli --user=default -u redis://cache:6379/0 ping",
    ],
)
def test_healthcheck_without_a_password_half_stays_silent(tmp_path: Path, probe: str) -> None:
    # FP-bait for the -u/--user and userinfo widening: no colon-separated password, no finding.
    assert _registry_rules(tmp_path, f"HEALTHCHECK CMD {probe} || exit 1\n") == []


# --- credential files copied into the image ----------------------------------------------------

_COPIED = "dockerfile-credential-in-instruction/credential-file-copied"
_CONTEXT = "dockerfile-credential-in-instruction/credential-file-in-build-context"


def _dcii(tmp_path: Path, dockerfile: str, extra: dict[str, str] | None = None) -> list[Finding]:
    (tmp_path / "Dockerfile").write_text(dockerfile, encoding="utf-8")
    for name, body in (extra or {}).items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return DockerfileCredentialInInstructionGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))


@pytest.mark.parametrize("line", [
    "COPY .env /app/.env",
    "COPY .env.production /app/",
    "ADD id_rsa /root/.ssh/id_rsa",
    "COPY --chown=app:app config/credentials.json /app/config/",
    'COPY [".netrc", "/root/.netrc"]',
    "COPY .ssh /root/.ssh",
    "COPY --from=builder /root/.aws /root/.aws",
    "COPY certs/release.jks /app/",
    "COPY app.py .git-credentials /app/",
])
def test_credential_file_copied_fires(tmp_path: Path, line: str) -> None:
    out = [f for f in _dcii(tmp_path, f"FROM python:3.12\n{line}\n") if f.rule == _COPIED]
    assert len(out) == 1 and out[0].severity == "high"
    assert out[0].location.endswith(":2")


@pytest.mark.parametrize("line", [
    # FP-bait: templates, public halves, ordinary files, and a credential named only as the destination.
    "COPY .env.example /app/.env.example",
    "COPY .env.sample .env.template /app/",
    "COPY id_rsa.pub /root/.ssh/authorized_keys",
    "COPY requirements.txt /app/",
    "COPY app /app/.env",
    "COPY nginx/cert.pem /etc/nginx/cert.pem",
    "# COPY .env /app/.env",
    "RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci",
])
def test_non_credential_copy_is_silent(tmp_path: Path, line: str) -> None:
    assert [f for f in _dcii(tmp_path, f"FROM python:3.12\n{line}\n") if f.rule == _COPIED] == []


def test_credential_copy_honours_the_pragma(tmp_path: Path) -> None:
    df = "# security: allow-dockerfile-credential-in-instruction\nFROM python:3.12\nCOPY .env /app/\n"
    assert _dcii(tmp_path, df) == []


# --- whole-context COPY with a local credential file not in .dockerignore ----------------------

_BROAD = "FROM python:3.12\nWORKDIR /app\nCOPY . .\n"


def test_context_copy_with_gitignored_env_and_no_dockerignore_fires(tmp_path: Path) -> None:
    out = [f for f in _dcii(tmp_path, _BROAD, {".gitignore": "node_modules/\n.env\n"}) if f.rule == _CONTEXT]
    assert len(out) == 1 and out[0].severity == "medium" and out[0].location.endswith(":3")
    assert "`.env`" in out[0].message


@pytest.mark.parametrize("gitignore", [".env*\n", "*.jks\n", "**/id_rsa\n", ".env.local\n"])
def test_context_copy_fires_for_each_gitignored_credential_shape(tmp_path: Path, gitignore: str) -> None:
    assert [f for f in _dcii(tmp_path, _BROAD, {".gitignore": gitignore}) if f.rule == _CONTEXT]


@pytest.mark.parametrize("dockerignore", [
    ".env\n", ".env*\n", "**/.env\n", "/.env\n", "*\n!src\n", ".git\n*.env\n.env\n",
])
def test_context_copy_with_dockerignore_excluding_it_is_silent(tmp_path: Path, dockerignore: str) -> None:
    extra = {".gitignore": ".env\n", ".dockerignore": dockerignore}
    assert [f for f in _dcii(tmp_path, _BROAD, extra) if f.rule == _CONTEXT] == []


def test_context_copy_with_dockerignore_re_including_env_still_fires(tmp_path: Path) -> None:
    extra = {".gitignore": ".env\n", ".dockerignore": "*\n!.env\n!src\n"}
    assert [f for f in _dcii(tmp_path, _BROAD, extra) if f.rule == _CONTEXT]


def test_context_copy_with_dockerignore_missing_env_still_fires(tmp_path: Path) -> None:
    extra = {".gitignore": ".env\nid_rsa\n", ".dockerignore": ".git\nnode_modules\n.env\n"}
    out = [f for f in _dcii(tmp_path, _BROAD, extra) if f.rule == _CONTEXT]
    assert len(out) == 1 and "`id_rsa`" in out[0].message and "`.env`" not in out[0].message


@pytest.mark.parametrize(("dockerfile", "gitignore"), [
    # FP-bait: a scoped copy cannot carry the file, and a .gitignore with no credential entry says
    # nothing about what sits on disk.
    ("FROM python:3.12\nCOPY src /app/src\nCOPY requirements.txt /app/\n", ".env\n"),
    (_BROAD, "node_modules/\n__pycache__/\n*.log\n"),
    (_BROAD, "!.env.example\n"),
])
def test_context_copy_silent_cases(tmp_path: Path, dockerfile: str, gitignore: str) -> None:
    assert [f for f in _dcii(tmp_path, dockerfile, {".gitignore": gitignore}) if f.rule == _CONTEXT] == []


def test_context_copy_reads_the_dockerignore_beside_a_nested_dockerfile(tmp_path: Path) -> None:
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "Dockerfile").write_text(_BROAD, encoding="utf-8")
    (tmp_path / "svc" / ".dockerignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    out = DockerfileCredentialInInstructionGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))
    assert [f for f in out if f.rule == _CONTEXT] == []


def test_committed_credential_named_file_is_not_this_rules_job(tmp_path: Path) -> None:
    # A `.env` the repo commits (and does not gitignore) is already public in git: copying it adds
    # nothing, and a secret committed to git is the secret-scanning guards' finding.
    out = _dcii(tmp_path, "FROM node:22\nCOPY .env.docker .env\n", {".env.docker": "PORT=3000\n"})
    assert [f for f in out if f.rule == _COPIED] == []


def test_committed_but_gitignored_credential_file_still_fires(tmp_path: Path) -> None:
    # A working-copy scan: the file is on disk, but .gitignore says it is not meant for git.
    extra = {".env": "API_KEY=sk-live\n", ".gitignore": ".env\n"}
    assert [f for f in _dcii(tmp_path, "FROM node:22\nCOPY .env .env\n", extra) if f.rule == _COPIED]


def test_env_glob_copy_fires(tmp_path: Path) -> None:
    out = _dcii(tmp_path, "FROM python:3.12\nCOPY .env* .\n", {".gitignore": ".env\n"})
    assert [f.rule for f in out if f.rule == _COPIED] == [_COPIED]


def test_credential_file_in_a_nested_service_dir_is_found_beside_its_dockerfile(tmp_path: Path) -> None:
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "Dockerfile").write_text("FROM python:3.12\nCOPY .env.docker /app/.env\n", encoding="utf-8")
    (tmp_path / "api" / ".env.docker").write_text("DEBUG=1\n", encoding="utf-8")
    out = DockerfileCredentialInInstructionGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))
    assert [f for f in out if f.rule == _COPIED] == []


# --- review round 1 ---------------------------------------------------------------------------

def _rules_of(findings: list[Finding]) -> set[str]:
    return {f.rule for f in findings}


_MULTI_STAGE = (
    "FROM node:20 AS builder\nWORKDIR /app\nCOPY . .\nRUN npm ci && npm run build\n"
    "FROM nginx:1.27\nCOPY --from=builder /app/dist /usr/share/nginx/html\n"
)


def test_a_builder_stage_context_copy_is_not_in_the_final_image(tmp_path: Path) -> None:
    assert _CONTEXT not in _rules_of(_dcii(tmp_path, _MULTI_STAGE, {".gitignore": ".env\n"}))


@pytest.mark.parametrize("dockerfile", [
    # the final stage copies the context itself
    "FROM node:20 AS builder\nRUN echo hi\nFROM nginx:1.27\nCOPY . /srv/\n",
    # the final stage is built FROM the stage that copied it, so it carries that layer
    "FROM node:20 AS builder\nCOPY . .\nFROM builder AS final\nRUN npm prune\n",
    # single stage
    "FROM python:3.12\nCOPY . /app\n",
])
def test_a_context_copy_the_final_image_carries_still_fires(tmp_path: Path, dockerfile: str) -> None:
    assert _CONTEXT in _rules_of(_dcii(tmp_path, dockerfile, {".gitignore": ".env\n"}))


def test_copy_from_a_stage_root_is_not_the_build_context(tmp_path: Path) -> None:
    df = "FROM alpine AS assets\nRUN mkdir /out\nFROM nginx\nCOPY --from=assets . /srv/\n"
    assert _CONTEXT not in _rules_of(_dcii(tmp_path, df, {".gitignore": ".env\n"}))


def test_a_per_dockerfile_dockerignore_is_read_first(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile.prod").write_text("FROM python:3.12\nCOPY . /app\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    prof = mkprofile(tmp_path, features={"docker"})
    assert _CONTEXT in _rules_of(DockerfileCredentialInInstructionGuard().run(tmp_path, prof))
    (tmp_path / "Dockerfile.prod.dockerignore").write_text(".env\n", encoding="utf-8")
    assert _CONTEXT not in _rules_of(DockerfileCredentialInInstructionGuard().run(tmp_path, prof))


def test_a_service_gitignore_beside_the_dockerfile_is_read(tmp_path: Path) -> None:
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "Dockerfile").write_text("FROM python:3.12\nCOPY .env .\n", encoding="utf-8")
    (tmp_path / "api" / ".env").write_text("K=v\n", encoding="utf-8")
    prof = mkprofile(tmp_path, features={"docker"})
    assert _COPIED not in _rules_of(DockerfileCredentialInInstructionGuard().run(tmp_path, prof))
    (tmp_path / "api" / ".gitignore").write_text(".env\n", encoding="utf-8")
    assert _COPIED in _rules_of(DockerfileCredentialInInstructionGuard().run(tmp_path, prof))


def test_a_glob_copy_of_committed_files_is_silent_and_of_ignored_or_absent_files_fires(tmp_path: Path) -> None:
    df = "FROM eclipse-temurin:21\nCOPY certs/*.jks /app/\n"
    assert _COPIED in _rules_of(_dcii(tmp_path, df))  # nothing in the tree: from a developer's disk
    (tmp_path / "certs").mkdir()
    (tmp_path / "certs" / "trust.jks").write_text("x", encoding="utf-8")
    assert _COPIED not in _rules_of(_dcii(tmp_path, df))  # committed: already public
    assert _COPIED in _rules_of(_dcii(tmp_path, df, {".gitignore": "*.jks\n"}))  # gitignored


@pytest.mark.parametrize("name", [".env.test.example", ".env.local.example", ".env.production.sample"])
def test_a_two_part_env_template_is_not_a_credential(tmp_path: Path, name: str) -> None:
    assert _COPIED not in _rules_of(_dcii(tmp_path, f"FROM node\nCOPY {name} /app/\n"))


@pytest.mark.parametrize("name", [".env.local", ".env.production"])
def test_a_real_env_file_still_fires(tmp_path: Path, name: str) -> None:
    assert _COPIED in _rules_of(_dcii(tmp_path, f"FROM node\nCOPY {name} /app/\n"))


def test_a_copy_the_dockerignore_excludes_is_silent(tmp_path: Path) -> None:
    files = {".gitignore": ".env\n", ".env": "K=v\n"}
    assert _COPIED in _rules_of(_dcii(tmp_path, "FROM node\nCOPY .env .\n", files))
    files[".dockerignore"] = ".env\n"
    assert _COPIED not in _rules_of(_dcii(tmp_path, "FROM node\nCOPY .env .\n", files))


def test_add_of_a_remote_url_is_not_a_repo_file(tmp_path: Path) -> None:
    assert _COPIED not in _rules_of(_dcii(tmp_path, "FROM alpine\nADD https://example.com/.netrc /root/\n"))


@pytest.mark.parametrize(("copy", "files", "ignore"), [
    # `.env`, `id_rsa` and `*.jks` in a `.dockerignore` match only the context root
    ("COPY config/.env /app/", {"config/.env": "K=v\n"}, ".env"),
    ("COPY keys/id_rsa /root/.ssh/", {"keys/id_rsa": "k\n"}, "id_rsa"),
    ("COPY certs/a.jks /app/", {"certs/a.jks": "x"}, "*.jks"),
    ("COPY certs/*.jks /app/", {"certs/a.jks": "x"}, "*.jks"),
])
def test_a_root_only_dockerignore_entry_does_not_cover_a_nested_copy(
    tmp_path: Path, copy: str, files: dict[str, str], ignore: str
) -> None:
    base = ignore.lstrip("*")
    extra = {**files, ".gitignore": f"*{base}\n" if ignore.startswith("*") else f"{ignore}\n"}
    assert _COPIED in _rules_of(_dcii(tmp_path, f"FROM node\n{copy}\n", {**extra, ".dockerignore": f"{ignore}\n"}))
    # anchored anywhere with `**/`, or naming the directory, it does leave the file out
    for covering in (f"**/{ignore}", copy.split()[1].split("/")[0]):
        assert _COPIED not in _rules_of(_dcii(tmp_path, f"FROM node\n{copy}\n", {**extra, ".dockerignore": f"{covering}\n"}))


@pytest.mark.parametrize("gitignore", ["", ".env*\n!.env.example\n"])
def test_a_glob_that_matches_only_a_committed_template_still_fires(tmp_path: Path, gitignore: str) -> None:
    files = {".env.example": "K=\n", ".gitignore": gitignore}
    assert _COPIED in _rules_of(_dcii(tmp_path, "FROM node\nCOPY .env* ./\n", files))


def test_a_dead_end_stage_is_a_build_target_and_still_fires(tmp_path: Path) -> None:
    # `test` is built only with `--target test`; nothing later builds on it or copies from it
    df = (
        "FROM node:20 AS base\nRUN npm i -g pnpm\nFROM base AS test\nCOPY . .\nRUN pnpm test\n"
        "FROM nginx:1.27\nCOPY --from=base /usr /usr\n"
    )
    assert _CONTEXT in _rules_of(_dcii(tmp_path, df, {".gitignore": ".env\n"}))
    # the same stage once a later stage copies from it is a builder again
    df2 = df.replace("--from=base", "--from=test")
    assert _CONTEXT not in _rules_of(_dcii(tmp_path, df2, {".gitignore": ".env\n"}))
