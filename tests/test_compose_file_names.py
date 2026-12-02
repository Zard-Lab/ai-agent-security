"""Compose file names: `compose.yaml` is scanned like `docker-compose.yml` (#1195).

Detection's `docker` feature and every compose guard used `docker-compose*` only, so a repo whose
one compose file was `compose.yaml` (the Compose spec's preferred name) detected no `docker` and got
no compose findings at all. Both now share `detect.is_compose_file_name`.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from agentsec.detect import detect, is_compose_file, is_compose_file_name
from agentsec.guards.ai_docker import AiDockerGuard
from agentsec.guards.base import iter_compose_files
from agentsec.guards.compose_credential_env_literal import ComposeCredentialEnvLiteralGuard
from agentsec.guards.compose_no_new_privileges import ComposeNoNewPrivilegesGuard
from agentsec.guards.docker_privileged_flags import DockerPrivilegedFlagsGuard
from agentsec.guards.npm_ignore_scripts import NpmIgnoreScriptsGuard
from tests.conftest import mkprofile

_SERVICE = (
    "services:\n"
    "  api:\n"
    "    image: alpine:3.20\n"
    "    privileged: true\n"
    "    environment:\n"
    "      DB_PASSWORD: hunter2secret\n"
)


@pytest.mark.parametrize(
    "name",
    [
        "compose.yaml", "compose.yml", "Compose.YAML", "compose.override.yaml", "compose.prod.yml",
        "compose-dev.yaml", "docker-compose.yml", "docker-compose.yaml", "docker-compose.override.yml",
        "docker-compose-dev.yml",
    ],
)
def test_compose_file_names_recognised(name: str) -> None:
    assert is_compose_file_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "composer.yml", "components.yaml", "compose.json", "compose.yaml.bak", "compose",
        "my-compose.yml", "docker-compose.md", "recompose.yaml", "ci.yml",
    ],
)
def test_non_compose_names_rejected(name: str) -> None:
    assert not is_compose_file_name(name)


def test_iter_compose_files_matches_the_name_predicate(tmp_path: Path) -> None:
    names = ["compose.yaml", "compose.override.yml", "docker-compose.yml", "components.yaml", "ci.yml"]
    for n in names:
        (tmp_path / n).write_text("services: {}\n", encoding="utf-8")
    assert sorted(f.name for f in iter_compose_files(tmp_path)) == sorted(n for n in names if is_compose_file_name(n))


@pytest.mark.parametrize("name", ["compose.yaml", "compose.yml", "docker-compose.yml"])
def test_compose_only_repo_detects_docker(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_text(_SERVICE, encoding="utf-8")
    assert "docker" in detect(tmp_path).features


def test_non_compose_yaml_does_not_detect_docker(tmp_path: Path) -> None:
    # FP-bait for the widening: the same content under a name Compose never loads is not a compose file.
    (tmp_path / "components.yaml").write_text(_SERVICE, encoding="utf-8")
    assert "docker" not in detect(tmp_path).features


@pytest.mark.parametrize(
    ("guard", "rule"),
    [
        (ComposeCredentialEnvLiteralGuard(), "compose-credential-env-literal/literal-credential"),
        (ComposeNoNewPrivilegesGuard(), "compose-no-new-privileges/missing"),
        (DockerPrivilegedFlagsGuard(), "docker-privileged-flags/privileged-or-host-namespace"),
    ],
)
def test_compose_yaml_only_repo_fires_end_to_end(tmp_path: Path, guard: object, rule: str) -> None:
    # Real detection, not a hand-built profile: the bug was detection and the guards agreeing to skip.
    (tmp_path / "compose.yaml").write_text(_SERVICE, encoding="utf-8")
    profile = detect(tmp_path)
    assert guard.applies(profile)  # type: ignore[attr-defined]
    assert any(f.rule == rule for f in guard.run(tmp_path, profile))  # type: ignore[attr-defined]


def test_ai_docker_reads_compose_yaml(tmp_path: Path) -> None:
    # `ai-docker` had its own `docker-compose` name filter after the glob; it would have dropped this file.
    (tmp_path / "compose.yaml").write_text(
        "services:\n  llm:\n    image: vllm/vllm-openai:latest\n    volumes:\n      - ./models:/app/models\n",
        encoding="utf-8",
    )
    findings = AiDockerGuard().run(tmp_path, detect(tmp_path))
    assert any(f.rule == "ai-docker/writable-model-mount" for f in findings)


def test_dev_compose_yaml_still_skipped(tmp_path: Path) -> None:
    # Opposite direction: the widening must not pull local-development compose files into scope.
    (tmp_path / "compose.dev.yaml").write_text(_SERVICE, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"docker"})
    assert ComposeCredentialEnvLiteralGuard().run(tmp_path, profile) == []


def test_npm_ignore_scripts_mitigation_in_compose_yaml_counts(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name": "app"}', encoding="utf-8")
    profile = mkprofile(tmp_path, features={"frontend"})
    assert NpmIgnoreScriptsGuard().run(tmp_path, profile) != []  # unmitigated: fires
    (tmp_path / "compose.yaml").write_text(
        'services:\n  web:\n    environment:\n      NPM_CONFIG_IGNORE_SCRIPTS: "true"\n', encoding="utf-8"
    )
    assert NpmIgnoreScriptsGuard().run(tmp_path, profile) == []


def test_no_module_globs_docker_compose_names_directly() -> None:
    # Principle test: a compose file list built from a `docker-compose*` glob misses `compose.yaml`.
    # Use `iter_compose_files` / `is_compose_file_name` instead.
    pkg = Path(__file__).resolve().parent.parent / "agentsec"
    pattern = re.compile(r"""["']docker-compose\*""")
    offenders = [
        str(p.relative_to(pkg)) for p in pkg.rglob("*.py") if pattern.search(p.read_text(encoding="utf-8"))
    ]
    assert offenders == []


# --- review fixes (#1196): a non-canonical name needs a top-level `services:` key ---

_WORKFLOW = (
    "name: ci\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
    "    services:\n      db:\n        image: postgres:16\n"
    "    env:\n      NPM_CONFIG_IGNORE_SCRIPTS: \"true\"\n"
    "    steps:\n      - run: npm ci\n"
)
_SCHEMA = (
    "$schema: https://json-schema.org/draft/2019-09/schema\nid: compose_spec.json\n"
    "properties:\n  services:\n    type: object\n"
)


@pytest.mark.parametrize(
    ("path", "text"),
    [(".github/workflows/compose-ci.yml", _WORKFLOW), ("schemas/compose-spec.yaml", _SCHEMA)],
    ids=["workflow", "schema"],
)
def test_compose_named_file_without_top_level_services_is_not_compose(
    tmp_path: Path, path: str, text: str
) -> None:
    # Marconi's two repros: the name matches `compose-*`, the content is not a compose file.
    f = tmp_path / path
    f.parent.mkdir(parents=True)
    f.write_text(text, encoding="utf-8")
    assert not is_compose_file(f)
    assert iter_compose_files(tmp_path) == []
    assert "docker" not in detect(tmp_path).features


def test_compose_named_workflow_does_not_silence_npm_ignore_scripts(tmp_path: Path) -> None:
    # The consequence that made it a finding: the workflow's env block read as a compose
    # service's and suppressed the repo-level `.npmrc` finding.
    (tmp_path / "package.json").write_text('{"name": "app"}', encoding="utf-8")
    wf = tmp_path / ".github" / "workflows" / "compose-ci.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text(_WORKFLOW, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"frontend"})
    assert any(f.location.startswith(".npmrc") for f in NpmIgnoreScriptsGuard().run(tmp_path, profile))


@pytest.mark.parametrize(
    ("name", "body"),
    [
        ("compose.override.yaml", _SERVICE),
        ("compose.prod.yml", _SERVICE),
        ("compose-dev.yaml", _SERVICE),
        ("compose-q.yml", '"services":\n  api:\n    image: alpine:3.20\n'),
    ],
    ids=["override", "profile", "hyphen", "quoted-key"],
)
def test_non_canonical_compose_name_with_services_is_compose(tmp_path: Path, name: str, body: str) -> None:
    # Opposite direction: an override or profile file is still compose when it has `services:`.
    f = tmp_path / name
    f.write_text(body, encoding="utf-8")
    assert is_compose_file(f)
    assert iter_compose_files(tmp_path) == [f]


@pytest.mark.parametrize("name", ["compose.yaml", "compose.yml", "docker-compose.override.yml"])
def test_canonical_compose_name_needs_no_services_key(tmp_path: Path, name: str) -> None:
    # An include-only or empty canonical file is still the compose file Compose loads.
    f = tmp_path / name
    f.write_text("include:\n  - other.yaml\n", encoding="utf-8")
    assert is_compose_file(f)
