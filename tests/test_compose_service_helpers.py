"""The shared compose-service readers in `guards/base.py` the runtime-posture rules build on (#1195):
`compose_service_env`, `compose_service_env_files`, `compose_service_mounts`, `compose_service_networks`,
`compose_service_datastore`, `compose_service_secrets`, `compose_secret_definitions` and
`is_secret_env_name`."""
from __future__ import annotations

import pytest

from agentsec.guards.base import (
    ComposeEnvVar,
    ComposeMount,
    ComposeSecretRef,
    compose_secret_definitions,
    compose_service_aliases,
    compose_service_datastore,
    compose_service_env,
    compose_service_env_files,
    compose_service_mounts,
    compose_service_networks,
    compose_service_secrets,
    is_secret_env_name,
    iter_compose_services,
)
from tests._timing import assert_growth


def _body(service_yaml: str) -> list[tuple[int, str]]:
    services = iter_compose_services("services:\n  app:\n    image: node:22\n" + service_yaml)
    assert len(services) == 1
    return services[0][2]


# --- environment ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ("    environment:\n      A: 1\n      B: ${B}\n", [("A", "1"), ("B", "${B}")]),
        ("    environment:\n      - A=1\n      - B\n      - C=\n", [("A", "1"), ("B", None), ("C", "")]),
        ('    environment:\n      - "A=x y"\n      - \'B=${B}\'\n', [("A", "x y"), ("B", "${B}")]),
        ("    environment:\n      A:\n      B: ~\n      C: null\n", [("A", None), ("B", None), ("C", None)]),
        ('    environment:\n      "A": "quoted"\n', [("A", "quoted")]),
        ('    environment: ["A=1", "B=${B}"]\n', [("A", "1"), ("B", "${B}")]),
        ("    environment: [A=1, B]\n", [("A", "1"), ("B", None)]),
        ("    environment: {A: 1, B: ${B}}\n", [("A", "1"), ("B", "${B}")]),
        ("    environment: {\n      A: 1,\n      B: 2\n    }\n", [("A", "1"), ("B", "2")]),
        # A block scalar's lines are its value, not names (the provider key after it is a real name).
        ("    environment:\n      PROMPT: |\n        OPENAI_API_KEY\n      ANTHROPIC_API_KEY: ${K}\n",
         [("PROMPT", "|"), ("ANTHROPIC_API_KEY", "${K}")]),
        # Brackets and commas inside a quoted flow value are text (#1281 round-2 L-A).
        ('    environment: {A: "x[", OPENAI_API_KEY: 2}\n', [("A", "x["), ("OPENAI_API_KEY", "2")]),
        ('    environment: ["A=x[", "OPENAI_API_KEY=2"]\n', [("A", "x["), ("OPENAI_API_KEY", "2")]),
        ('    environment: ["A=a,b", "C=3"]\n', [("A", "a,b"), ("C", "3")]),
        # An apostrophe inside a plain word does not open a quote.
        ("    environment: {A: it's, B: 2}\n", [("A", "it's"), ("B", "2")]),
        ("    ports:\n      - 3000:3000\n", []),
        ("    # environment:\n    #   A: 1\n", []),
        # A list entry whose content starts on the next line (#1282 L1).
        ("    environment:\n      -\n        B=2\n      - C=3\n", [("B", "2"), ("C", "3")]),
        # A quote after `=` opens a quoted value; YAML escapes keep the comma inside (#1282 L2).
        ('    environment: [A_TOKEN="x,y", B=1]\n', [("A_TOKEN", "x,y"), ("B", "1")]),
        # The flow item is one single-quoted scalar, so its `''` is an escaped `'` (#1282 review).
        ("    environment: ['A=it''s,z', B=1]\n", [("A", "it's,z"), ("B", "1")]),
        ('    environment: ["A=x\\"y,z", B=1]\n', [("A", 'x\\"y,z'), ("B", "1")]),
        # An anchor labels the block or the value; it is not part of either (#1282 M1).
        ("    environment: &env\n      A: 1\n", [("A", "1")]),
        ("    environment: &env {A: 1}\n", [("A", "1")]),
        ("    environment:\n      A_TOKEN: &tok abc\n", [("A_TOKEN", "abc")]),
        ("    environment:\n      A: &a\n", [("A", None)]),
        # After `=` a list entry is one scalar: a leading `&` is part of the value, not an anchor (#1282 N-M1).
        ("    environment:\n      - DB_PASSWORD=&hunter2\n      - X=&a b\n", [("DB_PASSWORD", "&hunter2"), ("X", "&a b")]),
        ("    environment: [DB_PASSWORD=&hunter2, K=&&x]\n", [("DB_PASSWORD", "&hunter2"), ("K", "&&x")]),
        ('    environment:\n      - Q="&x"\n      - &anchored R=1\n', [("Q", "&x"), ("R", "1")]),
        # A YAML single-quoted scalar folds `''` to `'`; a double-quoted or plain one keeps `''` (#1282 review).
        ("    environment:\n      A: 'it''s'\n", [("A", "it's")]),
        ("    environment: {A: 'it''s', B: 1}\n", [("A", "it's"), ("B", "1")]),
        ("    environment:\n      - 'A=it''s'\n", [("A", "it's")]),
        ("    environment:\n      A: ''''\n", [("A", "'")]),
        ('    environment:\n      A: "it\'\'s"\n', [("A", "it''s")]),
        ("    environment:\n      A: it''s\n", [("A", "it''s")]),
        ("    environment:\n      - B=it''s\n", [("B", "it''s")]),
        ("    environment: [A=it''s]\n", [("A", "it''s")]),
        # An alias is not resolved: it reads as nothing (see compose_service_aliases).
        ("    environment: *env\n", []),
        ("    environment:\n      <<: *common\n      B: 2\n", [("B", "2")]),
    ],
)
def test_compose_service_env(env: str, expected: list[tuple[str, str | None]]) -> None:
    assert [(v.name, v.value) for v in compose_service_env(_body(env))] == expected


def test_env_entries_carry_their_own_line() -> None:
    got = compose_service_env(_body("    environment:\n      A: 1\n\n      B: 2\n"))
    assert got == [ComposeEnvVar(5, "A", "1"), ComposeEnvVar(7, "B", "2")]


def test_multi_line_flow_entries_anchor_on_the_opening_line() -> None:
    # Pins the documented limit (#1282 review): every flow entry carries the key's line, so a per-line
    # pragma for one goes on the opening line. A pin of unchanged behaviour, not a discriminator.
    got = compose_service_env(_body("    environment: {\n      A: 1,\n      B: 2\n    }\n"))
    assert got == [ComposeEnvVar(4, "A", "1"), ComposeEnvVar(4, "B", "2")]
    mounts = compose_service_mounts(_body("    volumes: [\n      ./a:/a,\n      ./b:/b\n    ]\n"))
    assert [m.lineno for m in mounts] == [4, 4]


# --- env_file -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("block", "expected"),
    [
        ("    env_file: .env\n", [".env"]),
        ('    env_file: "./config/app.env"\n', ["./config/app.env"]),
        ("    env_file:\n      - .env\n      - ./secrets.env\n", [".env", "./secrets.env"]),
        ("    env_file: [.env, ./b.env]\n", [".env", "./b.env"]),
        ("    env_file:\n      - path: ./default.env\n        required: true\n      - path: ./override.env\n"
         "        required: false\n", ["./default.env", "./override.env"]),
        ("    environment:\n      A: 1\n", []),
        ("    env_file: &ef .env\n", [".env"]),
        ("    env_file: 'it''s.env'\n", ["it's.env"]),
        ('    env_file: "it\'\'s.env"\n', ["it''s.env"]),
    ],
)
def test_compose_service_env_files(block: str, expected: list[str]) -> None:
    assert [path for _, path in compose_service_env_files(_body(block))] == expected


# --- volumes --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("entry", "kind", "source", "target", "ro"),
    [
        ("./secrets/key.pem:/run/key.pem:ro", "bind", "./secrets/key.pem", "/run/key.pem", True),
        ("/var/run/docker.sock:/var/run/docker.sock", "bind", "/var/run/docker.sock", "/var/run/docker.sock", False),
        ("~/.ssh:/root/.ssh:ro,z", "bind", "~/.ssh", "/root/.ssh", True),
        ("data:/var/lib/data", "volume", "data", "/var/lib/data", False),
        ("/var/cache", "volume", "", "/var/cache", False),
        (r"C:\Users\me\.aws:/root/.aws:ro", "bind", r"C:\Users\me\.aws", "/root/.aws", True),
        ("${DATA:-archon_data}:/.archon", "volume", "${DATA:-archon_data}", "/.archon", False),
        ("${DATA:-./data}:/data", "bind", "${DATA:-./data}", "/data", False),
        ("${HOME}/.gitconfig:/home/app/.gitconfig", "bind", "${HOME}/.gitconfig", "/home/app/.gitconfig", False),
        ("${SRC}:/x", "unknown", "${SRC}", "/x", False),
        ('".:/workspace:rw"', "bind", ".", "/workspace", False),
        ("C:/data:/x", "bind", "C:/data", "/x", False),
        # Ambiguous: with no second `/` part, a drive-shaped `C:/x` reads as volume `C` at `/x`, the way a
        # Linux engine parses it (#1282 N-L3; `C:\\x` has no Linux reading and stays one anonymous path).
        ("C:/x", "volume", "C", "/x", False),
        # A one-letter named volume is not a Windows drive (#1282 L4).
        ("x:/y", "volume", "x", "/y", False),
        ("a:/data:ro", "volume", "a", "/data", True),
    ],
)
def test_short_syntax_mounts(entry: str, kind: str, source: str, target: str, ro: bool) -> None:
    got = compose_service_mounts(_body(f"    volumes:\n      - {entry}\n"))
    assert got == [ComposeMount(5, kind, source, target, ro)]


def test_long_syntax_mounts() -> None:
    body = _body(
        "    volumes:\n"
        "      - type: bind\n"
        "        source: ./creds.json\n"
        "        target: /app/creds.json\n"
        "        read_only: true\n"
        "        bind:\n"
        "          propagation: rprivate\n"
        "      - type: volume\n"
        "        source: cache\n"
        "        target: /cache\n"
        "      - type: tmpfs\n"
        "        target: /tmp\n"
    )
    assert compose_service_mounts(body) == [
        ComposeMount(5, "bind", "./creds.json", "/app/creds.json", True),
        ComposeMount(11, "volume", "cache", "/cache", False),
        ComposeMount(14, "tmpfs", "", "/tmp", False),
    ]


def test_flow_mounts() -> None:
    body = _body('    volumes: ["./a:/a:ro", {type: bind, source: /etc/x, target: /x}, cache:/c]\n')
    assert compose_service_mounts(body) == [
        ComposeMount(4, "bind", "./a", "/a", True),
        ComposeMount(4, "bind", "/etc/x", "/x", False),
        ComposeMount(4, "volume", "cache", "/c", False),
    ]


def test_a_long_syntax_mount_that_starts_on_the_next_line() -> None:
    # `-` alone, the mapping on the following lines: valid YAML (#1282 L1).
    body = _body("    volumes:\n      -\n        type: bind\n        source: /x\n        target: /y\n")
    assert compose_service_mounts(body) == [ComposeMount(5, "bind", "/x", "/y", False)]


def test_mounts_ignore_nested_and_commented_lines() -> None:
    body = _body("    volumes:\n      # - /etc:/etc\n      - ./a:/a\n    healthcheck:\n      test: ['CMD', 'x:/y']\n")
    assert [m.source for m in compose_service_mounts(body)] == ["./a"]


# --- secrets ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("block", "expected"),
    [
        ("    secrets:\n      - gh_token\n      - 'npm'\n", [(5, "gh_token", ""), (6, "npm", "")]),
        ("    secrets: [gh_token, \"npm\"]\n", [(4, "gh_token", ""), (4, "npm", "")]),
        ("    secrets:\n      - source: gh\n        target: /etc/gh\n        mode: 0400\n", [(5, "gh", "/etc/gh")]),
        ("    secrets:\n      -\n        source: gh\n", [(5, "gh", "")]),
        ("    secrets:\n      - {source: gh, target: x}\n", [(5, "gh", "x")]),
        ("    secrets: [{source: gh, target: x}, npm]\n", [(4, "gh", "x"), (4, "npm", "")]),
        ("    secrets:\n      # - old\n      - gh\n", [(6, "gh", "")]),
        # Aliases are skipped, not resolved; `build:`'s own secrets are build-time only.
        ("    secrets: *sec\n", []),
        ("    secrets:\n      - *gh\n", []),
        ("    build:\n      context: .\n      secrets:\n        - npm\n", []),
    ],
)
def test_compose_service_secrets(block: str, expected: list[tuple[int, str, str]]) -> None:
    assert compose_service_secrets(_body(block)) == [ComposeSecretRef(*e) for e in expected]


def test_compose_secret_definitions() -> None:
    text = (
        "services:\n  app:\n    image: x\n    secrets:\n      - a\n"
        "secrets:\n"
        "  a:\n    file: ./a.txt\n"
        "  b:\n    environment: \"B_TOKEN\"\n"
        "  c:\n    external: true\n"
        "  d:\n    external:\n      name: prod_d\n"
        "  e: {file: ./e.txt}\n"
        "  f:\n    external: false\n"
        "  g: *anchor\n"
        "  # h:\n  #   file: ./h.txt\n"
        "configs:\n  cfg:\n    file: ./cfg.txt\n"
    )
    assert compose_secret_definitions(text) == {
        "a": ("file", "./a.txt"),
        "b": ("environment", "B_TOKEN"),
        "c": ("external", ""),
        "d": ("external", ""),
        "e": ("file", "./e.txt"),
        "f": ("", ""),
        "g": ("", ""),
    }
    assert compose_secret_definitions("services:\n  app:\n    secrets:\n      - a\n") == {}


# --- networks -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("block", "expected"),
    [
        ("    networks:\n      - backend\n      - 'frontend'\n", ["backend", "frontend"]),
        ("    networks:\n      backend:\n        aliases:\n          - db\n      frontend:\n", ["backend", "frontend"]),
        ("    networks: [backend, frontend]\n", ["backend", "frontend"]),
        ("    networks: {backend: {aliases: [x]}, frontend: null}\n", ["backend", "frontend"]),
        ("    network_mode: host\n", []),
        ("    network_mode: service:vpn\n", []),
        # No `networks:` and no `network_mode:`: Compose puts the service on `default` (#1282 M2).
        ("    ports:\n      - 80:80\n", ["default"]),
        ("    networks: *nets\n", []),
    ],
)
def test_compose_service_networks(block: str, expected: list[str]) -> None:
    assert [name for _, name in compose_service_networks(_body(block))] == expected


def test_the_default_network_anchors_on_the_service_line() -> None:
    services = iter_compose_services("services:\n  db:\n    image: postgres\n  app:\n    build: .\n")
    assert [compose_service_networks(body) for _, _, body in services] == [[(2, "default")], [(4, "default")]]


# --- aliases --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("block", "expected"),
    [
        ("    environment: *env\n", [(4, "*env")]),
        ("    environment:\n      <<: *common\n      B: 2\n", [(5, "*common")]),
        ("    environment:\n      <<: [*a, *b]\n", [(5, "*a"), (5, "*b")]),
        ("    volumes:\n      - *data\n      - ./x:/x\n", [(5, "*data")]),
        ("    networks: [*n, back]\n", [(4, "*n")]),
        ("    labels: {a: *x}\n", [(4, "*x")]),
        # Not aliases: a glob in a command, an anchor, a comment, a multiplication.
        ("    command: ls *.txt\n", []),
        ("    environment: &env\n      A: 1\n", []),
        ("    # environment: *env\n", []),
        ("    entrypoint: [sh, -c, 'echo $((2 * 3))']\n", []),
    ],
)
def test_compose_service_aliases(block: str, expected: list[tuple[int, str]]) -> None:
    assert compose_service_aliases(_body(block)) == expected


# --- datastore ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("image", "expected"),
    [
        ("postgres:17-alpine", "datastore image postgres"),
        ("bitnami/postgresql:16", "datastore image bitnami/postgresql"),
        ("pgvector/pgvector:pg16", "datastore image pgvector/pgvector"),
        ("docker.elastic.co/elasticsearch/elasticsearch:8.15.0", "datastore image elasticsearch/elasticsearch"),
        ("qdrant/qdrant@sha256:" + "a" * 64, "datastore image qdrant/qdrant"),
        ("timescale/timescaledb-ha:pg16", "datastore image timescale/timescaledb-ha"),
        ('"redis:7"', "datastore image redis"),
        ("${DB_IMAGE:-mongo:7}", "datastore image mongo"),
        # Not datastores: an app image, a backup tool named after one, a Postgres admin UI.
        ("node:22", None),
        ("prodrigestivill/postgres-backup-local", None),
        ("dpage/pgadmin4", None),
    ],
)
def test_compose_service_datastore(image: str, expected: str | None) -> None:
    body = iter_compose_services(f"services:\n  svc:\n    image: {image}\n")[0][2]
    assert compose_service_datastore(body) == expected


def test_a_service_named_like_a_datastore_without_a_datastore_image_is_not_one() -> None:
    body = iter_compose_services("services:\n  postgres:\n    build: ./db\n")[0][2]
    assert compose_service_datastore(body) is None


# --- secret names ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    "name",
    ["DB_PASSWORD", "github_token", "STRIPE_SECRET_KEY", "OPENAI_API_KEY", "DATABASE_DSN", "SMTP_PASS",
     "AWS_ACCESS_KEY_ID", "PGPASSWD", "JWT_SALT"],
)
def test_secret_env_names(name: str) -> None:
    assert is_secret_env_name(name)


@pytest.mark.parametrize(
    "name",
    ["PORT", "POSTGRES_PASSWORD_FILE", "MYSQL_ALLOW_EMPTY_PASSWORD", "MYSQL_RANDOM_ROOT_PASSWORD", "NODE_ENV",
     "PASSPORT_STRATEGY"],
)
def test_non_secret_env_names(name: str) -> None:
    assert not is_secret_env_name(name)


# --- linearity ------------------------------------------------------------------------------------------------

@pytest.mark.slow
def test_a_hostile_flow_environment_is_linear() -> None:
    # Unbalanced brackets, quotes and interpolations in one long flow value: one pass each.
    def scan(n: int) -> None:
        value = ('"x[{' + "'" * 3 + '${A:-' + "[" * 5 + '",') * n
        compose_service_env(_body(f"    environment: [{value}]\n"))

    assert_growth(scan, [4000, 8000, 16000, 32000], expected="linear")
