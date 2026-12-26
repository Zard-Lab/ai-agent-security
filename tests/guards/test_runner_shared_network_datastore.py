"""Tests for the runner-shared-network-datastore guard (#1195 RT005)."""
from __future__ import annotations

import pytest

from agentsec.findings import Finding, _is_review_finding
from agentsec.guards.compose_no_network_segmentation import ComposeNoNetworkSegmentationGuard
from agentsec.guards.runner_shared_network_datastore import RunnerSharedNetworkDatastoreGuard
from tests.guards._common import *  # noqa: F401,F403

_SHARED = "runner-shared-network-datastore/shared-network"
_P_SHARED = "runner-shared-network-datastore/probable-shared-network"
_ALIAS = "runner-shared-network-datastore/unread-alias"
_PRAGMA = "# security: allow-runner-shared-network-datastore"

# Archon's upstream shape (coleam00/Archon, `dev`, read 2026-12-21): the agent server, built locally
# from a Dockerfile carrying Archon's OCI source label, shares `archon-network` with postgres, caddy
# (loads .env) and the auth service (loads .env). ITMC's field case.
_ARCHON_COMPOSE = (
    "services:\n"
    "  app:\n"
    "    build: .\n"
    "    image: archon\n"
    "    env_file: .env\n"
    "    networks:\n"
    "      - archon-network\n"
    "  postgres:\n"
    "    image: postgres:17-alpine\n"
    "    environment:\n"
    "      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-postgres}\n"
    "    networks:\n"
    "      - archon-network\n"
    "  caddy:\n"
    "    image: caddy:2-alpine\n"
    "    env_file: .env\n"
    "    networks:\n"
    "      - archon-network\n"
    "  auth-service:\n"
    "    build: ./auth-service\n"
    "    env_file: .env\n"
    "    networks:\n"
    "      - archon-network\n"
    "networks:\n"
    "  archon-network:\n"
)
_ARCHON_DOCKERFILE = (
    "FROM oven/bun:1.2-slim AS production\n"
    'LABEL org.opencontainers.image.source="https://github.com/coleam00/Archon"\n'
    'CMD ["bun", "run", "start"]\n'
)
_LABELLED = "    labels:\n      agentsec.runner: \"true\"\n"
_RUNNER = f"  agent:\n    image: alpine:3\n{_LABELLED}"


def _run(
    tmp_path: Path, compose: str, files: dict[str, str] | None = None, name: str = "docker-compose.yml"
) -> list[Finding]:
    (tmp_path / name).write_text(compose, encoding="utf-8")
    for path, text in (files or {}).items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text, encoding="utf-8")
    return RunnerSharedNetworkDatastoreGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))


def _rules(findings: list[Finding]) -> list[tuple[str, str]]:
    return [(f.rule, f.severity) for f in findings]


def _two(neighbour: str, runner_nets: str = "    networks:\n      - backend\n") -> str:
    return f"services:\n{_RUNNER}{runner_nets}{neighbour}"


_DB = "  db:\n    image: postgres:16\n    networks:\n      - backend\n"


# --- fires -------------------------------------------------------------------------------------


def test_archon_runner_beside_postgres_fires_medium_once_naming_every_neighbour(tmp_path: Path) -> None:
    """ITMC's field case: one finding on the runner's network line, listing the three neighbours."""
    findings = _run(tmp_path, _ARCHON_COMPOSE, {"Dockerfile": _ARCHON_DOCKERFILE})
    assert _rules(findings) == [(_SHARED, "medium")]
    hit = findings[0]
    assert hit.location.endswith("docker-compose.yml:7")
    assert "'archon-network'" in hit.message
    assert "'postgres' datastore image postgres" in hit.message
    assert "'caddy' loads env_file .env" in hit.message
    assert "'auth-service' loads env_file .env" in hit.message
    assert "coleam00/archon" in hit.message  # the marker's reason is quoted
    assert not _is_review_finding(hit)


@pytest.mark.parametrize(
    ("neighbour", "why"),
    [
        (_DB, "datastore image postgres"),
        ("  cache:\n    image: redis:7\n    networks: [backend]\n", "datastore image redis"),
        ("  vec:\n    image: qdrant/qdrant:v1.12\n    networks:\n      backend:\n", "datastore image qdrant/qdrant"),
        ("  api:\n    image: myapi:1\n    environment:\n      STRIPE_SECRET_KEY: ${STRIPE_SECRET_KEY}\n"
         "    networks:\n      - backend\n", "holds the secret STRIPE_SECRET_KEY"),
        ("  api:\n    image: myapi:1\n    environment:\n      - DB_PASSWORD\n    networks:\n      - backend\n",
         "holds the secret DB_PASSWORD"),
        ("  api:\n    image: myapi:1\n    env_file: [api.env]\n    networks:\n      - backend\n",
         "loads env_file api.env"),
    ],
)
def test_a_runner_beside_a_datastore_or_secret_holder_fires_medium(
    tmp_path: Path, neighbour: str, why: str
) -> None:
    findings = _run(tmp_path, _two(neighbour))
    assert _rules(findings) == [(_SHARED, "medium")], neighbour
    assert why in findings[0].message
    assert findings[0].location.endswith("docker-compose.yml:7")


def test_two_runners_on_one_network_fire_high_on_each(tmp_path: Path) -> None:
    """The multi-tenant case: each runner reaches the other's workspace."""
    compose = (
        "services:\n"
        f"{_RUNNER}    networks:\n      - runners\n"
        "  other:\n    image: ghcr.io/actions/actions-runner:2.321.0\n    networks:\n      - runners\n"
    )
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_SHARED, "high"), (_SHARED, "high")]
    assert "'other' is an agent runner (runner image actions/actions-runner)" in findings[0].message
    assert "'agent' is an agent runner" in findings[1].message


def test_one_finding_per_shared_network(tmp_path: Path) -> None:
    compose = (
        "services:\n"
        f"{_RUNNER}    networks:\n      - backend\n      - cache-net\n"
        f"{_DB}"
        "  cache:\n    image: redis:7\n    networks:\n      - cache-net\n"
    )
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_SHARED, "medium"), (_SHARED, "medium")]
    assert [f.location.rsplit(":", 1)[1] for f in findings] == ["7", "8"]


def test_a_network_declared_only_by_the_neighbour_counts(tmp_path: Path) -> None:
    """The runner sits on the implicit default network; the datastore joins `default` by name."""
    compose = f"services:\n{_RUNNER}  db:\n    image: postgres:16\n    networks:\n      - default\n"
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_SHARED, "medium")]
    assert findings[0].location.endswith("docker-compose.yml:2")  # the runner's own line


@pytest.mark.parametrize(
    "nets",
    [
        "    networks: [backend]\n",
        "    networks: {backend: {}}\n",
        "    networks:\n      backend:\n        aliases: [agent]\n",
        "    networks:\n    - backend\n",
    ],
)
def test_network_syntax_forms_fire(tmp_path: Path, nets: str) -> None:
    assert _rules(_run(tmp_path, _two(_DB, nets))) == [(_SHARED, "medium")], nets


def test_probable_runner_fires_one_step_lower_as_a_review_signal(tmp_path: Path) -> None:
    compose = (
        "services:\n"
        "  bot:\n    build: .\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
        "    networks:\n      - backend\n"
        f"{_DB}"
    )
    findings = _run(tmp_path, compose, {"Dockerfile": "FROM python:3.12\n"})
    assert _rules(findings) == [(_P_SHARED, "low")]
    assert _is_review_finding(findings[0])
    assert "looks like it runs" in findings[0].message
    assert 'agentsec.runner: "true"' in findings[0].message


def test_a_probable_runner_beside_a_proven_one_is_medium(tmp_path: Path) -> None:
    compose = (
        "services:\n"
        "  bot:\n    build: .\n    volumes:\n      - ~/.ssh:/root/.ssh\n    networks:\n      - runners\n"
        f"{_RUNNER}    networks:\n      - runners\n"
    )
    findings = _run(tmp_path, compose, {"Dockerfile": "FROM python:3.12\n"})
    # The proven runner sees a probable one (not proven): MEDIUM. The probable one sees a proven one: MEDIUM.
    assert sorted(_rules(findings)) == sorted([(_SHARED, "medium"), (_P_SHARED, "medium")])


# --- stays silent ------------------------------------------------------------------------------


def test_only_the_implicit_default_network_is_left_to_the_segmentation_guard(tmp_path: Path) -> None:
    """Border (Rule 1): no service declares a network, so the segmentation guard fires and this one does not."""
    compose = f"services:\n{_RUNNER}  db:\n    image: postgres:16\n"
    assert _run(tmp_path, compose) == []
    seg = ComposeNoNetworkSegmentationGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))
    assert [f.rule for f in seg] == ["compose-no-network-segmentation/default-network-only"]


def test_implicit_default_sharing_beside_a_declared_network_elsewhere_is_silent(tmp_path: Path) -> None:
    """A third service declares a network (so the file reads as segmented), but the runner and the
    database share only the implicit default: not a declared network."""
    compose = (
        f"services:\n{_RUNNER}  db:\n    image: postgres:16\n"
        "  proxy:\n    image: nginx:1.27\n    networks:\n      - edge\n"
    )
    assert _run(tmp_path, compose) == []


@pytest.mark.parametrize(
    "neighbour",
    [
        "  web:\n    image: nginx:1.27\n    networks:\n      - backend\n",
        "  api:\n    image: myapi:1\n    environment:\n      MAX_TOKENS: ${MAX_TOKENS}\n      LOG_LEVEL: info\n"
        "    networks:\n      - backend\n",
        "  api:\n    image: myapi:1\n    environment:\n      API_TOKEN: \"\"\n    networks:\n      - backend\n",
        "  api:\n    image: myapi:1\n    environment:\n      # DB_PASSWORD: x\n    networks:\n      - backend\n",
        "  db:\n    image: postgres:16\n    networks:\n      - other\n",
        "  db:\n    image: postgres:16\n    network_mode: host\n",
        "  db:\n    image: postgres:16\n    networks:\n      # - backend\n      - other\n",
    ],
)
def test_a_neighbour_that_does_not_matter_or_is_not_on_the_network_is_silent(
    tmp_path: Path, neighbour: str
) -> None:
    assert _run(tmp_path, _two(neighbour)) == [], neighbour


def test_a_non_runner_beside_a_datastore_is_silent(tmp_path: Path) -> None:
    compose = "services:\n  api:\n    image: myapi:1\n    networks:\n      - backend\n" + _DB
    assert _run(tmp_path, compose) == []


def test_a_locally_built_llm_app_beside_its_database_is_not_a_runner_here(tmp_path: Path) -> None:
    """The provider-key signal is off, as in RT002: an LLM app on a network with its own database is
    the ordinary shape (the flagship's agent-api), not a runner beside a datastore."""
    compose = (
        "services:\n"
        "  api:\n    build: .\n    environment:\n      OPENAI_API_KEY: ${OPENAI_API_KEY}\n"
        "    networks:\n      - backend\n"
        f"{_DB}"
    )
    assert _run(tmp_path, compose, {"Dockerfile": "FROM python:3.12\n"}) == []


def test_a_locally_built_socket_proxy_is_not_a_runner_here(tmp_path: Path) -> None:
    """The flagship's hardened docker-proxy: built FROM a socket-proxy image, on an internal network
    with the API that holds secrets. A socket proxy is a control, not a runner."""
    compose = (
        "services:\n"
        "  agent-api:\n    build: ./api\n    command: uvicorn app:app\n"
        "    environment:\n      LLM_API_KEY: ${LLM_API_KEY}\n    networks:\n      - docker-proxy-network\n"
        "  docker-proxy:\n    build:\n      context: ./infra/socket-proxy\n    image: hwh-socket-proxy:local\n"
        "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n"
        "    networks:\n      - docker-proxy-network\n"
    )
    files = {"infra/socket-proxy/Dockerfile": "FROM tecnativa/docker-socket-proxy:v0.4.2\nRUN apk upgrade\n"}
    assert _run(tmp_path, compose, files) == []
    # Narrowing check (Rule 1): the same service built FROM anything else is still a probable runner.
    files = {"infra/socket-proxy/Dockerfile": "FROM python:3.12\n"}
    assert _rules(_run(tmp_path, compose, files)) == [(_P_SHARED, "low")]


def test_dev_compose_file_is_skipped(tmp_path: Path) -> None:
    assert _run(tmp_path, _two(_DB), name="docker-compose.dev.yml") == []


def test_pragma_silences_the_file_and_a_quoted_one_does_not(tmp_path: Path) -> None:
    body = _two(_DB)
    assert _run(tmp_path, f"{_PRAGMA}\n{body}") == []
    quoted = body.replace("    image: alpine:3\n", f'    image: alpine:3\n    command: ["echo", "{_PRAGMA}"]\n')
    assert _rules(_run(tmp_path, quoted)) == [(_SHARED, "medium")]


def test_applies_only_with_docker(tmp_path: Path) -> None:
    guard = RunnerSharedNetworkDatastoreGuard()
    assert guard.applies(mkprofile(tmp_path, features={"docker"}))
    assert not guard.applies(mkprofile(tmp_path, features={"python"}))


# --- aliases -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("where", "aliased"),
    [
        ("runner", "    networks: *nets\n"),
        ("runner", "    <<: *common\n"),
        ("neighbour", "  db:\n    image: postgres:16\n    networks: *nets\n"),
        ("neighbour", "  db:\n    <<: *db-base\n"),
    ],
)
def test_an_alias_that_can_change_the_networks_is_reported_as_unread(
    tmp_path: Path, where: str, aliased: str
) -> None:
    if where == "runner":
        compose = f"services:\n{_RUNNER}{aliased}" + _DB
    else:
        compose = f"services:\n{_RUNNER}    networks:\n      - other\n{aliased}"
    findings = _run(tmp_path, compose)
    assert (_ALIAS, "low") in _rules(findings), compose
    assert _is_review_finding(next(f for f in findings if f.rule == _ALIAS))


def test_an_alias_that_cannot_change_the_networks_is_silent(tmp_path: Path) -> None:
    compose = _two(_DB.replace("    image: postgres:16\n", "    image: postgres:16\n    logging: *default-logging\n"))
    assert _rules(_run(tmp_path, compose)) == [(_SHARED, "medium")]


def test_an_alias_without_a_runner_is_silent(tmp_path: Path) -> None:
    compose = "services:\n  api:\n    image: myapi:1\n    networks: *nets\n" + _DB
    assert _run(tmp_path, compose) == []


# --- round-1 review: interpolated network names are reported as unread (M1) ----------------------

_INTERP = "runner-shared-network-datastore/unread-network-name"


@pytest.mark.parametrize(
    "compose",
    [
        # Both sides on `${NET:-backend}`: nothing is readable, so the shared network is not seen.
        f"services:\n{_RUNNER}    networks:\n      - ${{NET:-backend}}\n"
        "  db:\n    image: postgres:16\n    networks:\n      - ${NET:-backend}\n",
        # Only the neighbour interpolates.
        f"services:\n{_RUNNER}    networks:\n      - backend\n"
        "  db:\n    image: postgres:16\n    networks: [\"${NET}\"]\n",
        # A mapping key.
        f"services:\n{_RUNNER}    networks:\n      ${{COMPOSE_PROJECT_NAME}}_net:\n"
        "  db:\n    image: postgres:16\n    networks:\n      - backend\n",
    ],
)
def test_an_interpolated_network_name_is_reported_as_unread(tmp_path: Path, compose: str) -> None:
    findings = _run(tmp_path, compose)
    assert (_INTERP, "low") in _rules(findings), compose
    hit = next(f for f in findings if f.rule == _INTERP)
    assert _is_review_finding(hit)
    assert "docker compose config" in hit.message


def test_an_interpolated_network_name_without_a_runner_is_silent(tmp_path: Path) -> None:
    compose = "services:\n  api:\n    image: myapi:1\n    networks:\n      - ${NET}\n" + _DB
    assert _run(tmp_path, compose) == []


def test_plain_network_names_draw_no_unread_finding(tmp_path: Path) -> None:
    """Interpolation elsewhere in the service (an env value) is not a network name."""
    neighbour = _DB.replace("    image: postgres:16\n", "    image: postgres:16\n    environment:\n      PGDATA: ${PGDATA}\n")
    assert _rules(_run(tmp_path, _two(neighbour))) == [(_SHARED, "medium")]


# --- round-3 review: `network_mode: service:<x>` joins x's network namespace outright ---------------

_NS = "runner-shared-network-datastore/shared-namespace"
_PG = "  db:\n    image: postgres:16\n"


@pytest.mark.parametrize(
    "mode",
    [
        '    network_mode: "service:db"\n',
        "    network_mode: service:db\n",
        "    network_mode: 'service:db'\n",
        "    network_mode: service:db  # share the db's localhost\n",
    ],
)
def test_a_runner_in_a_datastores_namespace_fires_high(tmp_path: Path, mode: str) -> None:
    """The runner shares the database's localhost: no network to declare, nothing to segment."""
    findings = _run(tmp_path, f"services:\n{_RUNNER}{mode}{_PG}")
    assert _rules(findings) == [(_NS, "high")], mode
    hit = findings[0]
    assert hit.location.endswith("docker-compose.yml:6")  # the runner's network_mode line
    assert "'db' datastore image postgres" in hit.message
    assert "network_mode: service:db" in hit.message
    assert "127.0.0.1" in hit.message
    assert not _is_review_finding(hit)


@pytest.mark.parametrize(
    "neighbour",
    [
        "  cache:\n    image: redis:7\n",
        "  api:\n    image: myapi:1\n    environment:\n      STRIPE_SECRET_KEY: ${STRIPE_SECRET_KEY}\n",
        "  api:\n    image: myapi:1\n    env_file: .env\n",
        "  other:\n    image: ghcr.io/actions/actions-runner:2.321.0\n",
    ],
)
def test_a_runner_in_a_secret_holders_or_runners_namespace_fires_high(tmp_path: Path, neighbour: str) -> None:
    target = neighbour.split(":", 1)[0].strip()
    findings = _run(tmp_path, f"services:\n{_RUNNER}    network_mode: service:{target}\n{neighbour}")
    assert (_NS, "high") in _rules(findings), neighbour
    assert f"'{target}'" in next(f for f in findings if f.rule == _NS).message


def test_a_datastore_in_a_runners_namespace_fires_on_the_runner(tmp_path: Path) -> None:
    """The reverse direction: the database joins the runner's namespace, which is the same localhost."""
    compose = f"services:\n{_RUNNER}{_PG}    network_mode: service:agent\n"
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_NS, "high")]
    assert findings[0].location.endswith("docker-compose.yml:2")  # the runner's own line
    assert "'db' datastore image postgres (network_mode: service:agent)" in findings[0].message


def test_a_runner_and_a_datastore_in_a_third_services_namespace_fire(tmp_path: Path) -> None:
    """Both join `net`'s namespace, so they share one localhost even though neither names the other."""
    compose = (
        f"services:\n{_RUNNER}    network_mode: service:net\n{_PG}    network_mode: service:net\n"
        "  net:\n    image: alpine:3\n"
    )
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_NS, "high")]
    assert "'db' datastore image postgres" in findings[0].message
    assert "'net'" not in findings[0].message  # a plain alpine owner holds nothing


def test_container_mode_resolves_through_container_name(tmp_path: Path) -> None:
    """`container:<x>` names a container, so it is matched to the service whose `container_name:` is x."""
    db = "  db:\n    image: postgres:16\n    container_name: pg\n"
    findings = _run(tmp_path, f"services:\n{_RUNNER}    network_mode: container:pg\n{db}")
    assert _rules(findings) == [(_NS, "high")]
    # A compose service name is not a container name: `container:db` is some other container.
    assert _run(tmp_path, f"services:\n{_RUNNER}    network_mode: container:db\n{_PG}") == []


@pytest.mark.parametrize(
    "compose",
    [
        # The runner joins an ordinary service's namespace.
        f"services:\n{_RUNNER}    network_mode: service:web\n  web:\n    image: nginx:1.27\n",
        # A non-runner joins the database's namespace.
        f"services:\n  api:\n    image: myapi:1\n    network_mode: service:db\n{_PG}",
        # A non-runner whose namespace the database joins.
        f"services:\n  api:\n    image: myapi:1\n{_PG}    network_mode: service:api\n",
        # Not a service namespace.
        f"services:\n{_RUNNER}    network_mode: host\n{_PG}",
        f"services:\n{_RUNNER}    network_mode: bridge\n{_PG}",
        f"services:\n{_RUNNER}    network_mode: none\n{_PG}",
        # A service that does not exist in the file.
        f"services:\n{_RUNNER}    network_mode: service:postgres\n{_PG}",
        # Commented out.
        f"services:\n{_RUNNER}    # network_mode: service:db\n{_PG}    network_mode: none\n",
    ],
)
def test_a_namespace_that_holds_nothing_or_is_not_a_service_is_silent(tmp_path: Path, compose: str) -> None:
    assert _run(tmp_path, compose) == [], compose


def test_a_namespace_cycle_does_not_hang_or_fire(tmp_path: Path) -> None:
    compose = (
        f"services:\n{_RUNNER}    network_mode: service:a\n"
        "  a:\n    image: alpine:3\n    network_mode: service:b\n"
        "  b:\n    image: alpine:3\n    network_mode: service:a\n"
    )
    assert _run(tmp_path, compose) == []


def test_the_pragma_silences_the_namespace_rule(tmp_path: Path) -> None:
    compose = f"services:\n{_RUNNER}    network_mode: service:db\n{_PG}"
    assert _run(tmp_path, f"{_PRAGMA}\n{compose}") == []


# --- stack review (Marconi): a finding names at most five neighbours, so the report stays linear ----


def _datastores(n: int, joins: str = "    networks:\n      - backend\n") -> str:
    return "".join(f"  db{i}:\n    image: postgres:16\n{joins}" for i in range(n))


def test_a_crowded_network_names_five_neighbours_and_counts_the_rest(tmp_path: Path) -> None:
    findings = _run(tmp_path, _two(_datastores(8)))
    assert _rules(findings) == [(_SHARED, "medium")]  # still fires, once
    message = findings[0].message
    assert all(f"'db{i}' datastore image postgres" in message for i in range(5))
    assert "'db5'" not in message and "'db7'" not in message
    assert message.count("; and 3 more") == 1


def test_five_neighbours_are_all_named_with_no_count(tmp_path: Path) -> None:
    message = _run(tmp_path, _two(_datastores(5)))[0].message
    assert all(f"'db{i}'" in message for i in range(5))
    assert "more" not in message


def test_the_runner_that_raises_the_severity_is_named_even_past_five(tmp_path: Path) -> None:
    """The proven runner is the seventh neighbour in file order; it is listed first, since it is why
    the finding is high."""
    other = "  other:\n    image: alpine:3\n" + _LABELLED + "    networks:\n      - backend\n"
    findings = [f for f in _run(tmp_path, _two(_datastores(6) + other)) if f.location.endswith(":7")]
    assert _rules(findings) == [(_SHARED, "high")]
    assert "'other' is an agent runner" in findings[0].message
    assert "; and 2 more" in findings[0].message


def test_a_crowded_namespace_names_five_neighbours_and_counts_the_rest(tmp_path: Path) -> None:
    findings = _run(tmp_path, f"services:\n{_RUNNER}" + _datastores(7, "    network_mode: service:agent\n"))
    assert _rules(findings) == [(_NS, "high")]
    message = findings[0].message
    assert "'db0' datastore image postgres (network_mode: service:agent)" in message
    assert "'db5'" not in message
    assert message.count("; and 2 more") == 1


@pytest.mark.parametrize("joins", ["    networks:\n      - backend\n", "    network_mode: service:s0\n"])
def test_report_size_grows_linearly_with_the_service_count(tmp_path: Path, joins: str) -> None:
    """Every service is a labelled runner on one network or namespace, so each finding has n - 1
    neighbours. Naming them all made the text grow 4x per doubling (86 MB at 1,000); capped, 2x."""

    def text_size(n: int) -> int:
        services = "".join(
            f"  s{i}:\n    image: alpine:3\n{_LABELLED}" + ("" if i == 0 and "service:" in joins else joins)
            for i in range(n)
        )
        root = tmp_path / str(n)
        root.mkdir()
        return sum(len(f.message) for f in _run(root, f"services:\n{services}"))

    small, large = text_size(100), text_size(200)
    assert large < 2.3 * small, (small, large)


# --- stack review round 4: a crowd of runners never hides the database (M1), proven first (L2) ----

_NET = "    networks:\n      - backend\n"


def _labelled(name: str) -> str:
    return f"  {name}:\n    image: alpine:3\n{_LABELLED}{_NET}"


def _probable(name: str) -> str:
    return f"  {name}:\n    build: .\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n{_NET}"


def test_a_crowd_of_runners_never_hides_the_datastore(tmp_path: Path) -> None:
    compose = "services:\n" + "".join(_labelled(f"r{i}") for i in range(6)) + _DB
    findings = _run(tmp_path, compose)
    assert len(findings) == 6 and {f.severity for f in findings} == {"high"}
    for f in findings:
        assert "'db' datastore image postgres" in f.message, f.message
        assert "; and 1 more" in f.message


def test_probable_runners_never_hide_the_datastore_or_the_proven_runner(tmp_path: Path) -> None:
    """The proven runner `other` is last in file order, after five probable runners and the database:
    it is named (it raised the severity), and so is the database."""
    compose = (
        "services:\n" + _labelled("agent") + "".join(_probable(f"p{i}") for i in range(5)) + _DB + _labelled("other")
    )
    findings = _run(tmp_path, compose, {"Dockerfile": "FROM python:3.12\n"})
    agent = next(f for f in findings if f.rule == _SHARED and "Service 'agent'" in f.message)
    assert agent.severity == "high"
    assert "'other' is an agent runner" in agent.message
    assert "'db' datastore image postgres" in agent.message
    assert agent.message.index("'other'") < agent.message.index("'db'") < agent.message.index("'p0'")
    assert "; and 2 more" in agent.message
