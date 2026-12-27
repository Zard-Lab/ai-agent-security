"""Tests for AgentImageBlanketSudoGuard: both halves in one image fire, either half alone does not."""
from __future__ import annotations

import pytest

from agentsec.findings import Finding
from agentsec.guards.agent_image_blanket_sudo import AgentImageBlanketSudoGuard
from tests._timing import assert_growth
from tests.guards._common import *  # noqa: F401,F403

_AGENT = "RUN npm install -g @anthropic-ai/claude-code\n"
_GRANT = "RUN echo 'node ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/node\n"
_FROM = "FROM node:22\n"


def _run(root: Path, dockerfile: str, name: str = "Dockerfile") -> list[Finding]:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dockerfile, encoding="utf-8")
    return AgentImageBlanketSudoGuard().run(root, mkprofile(root, features={"docker"}))


def test_agent_with_blanket_sudo_fires(tmp_path: Path) -> None:
    found = _run(tmp_path, _FROM + _AGENT + _GRANT + "USER node\n")
    assert [(f.rule, f.severity, f.location) for f in found] == [
        ("agent-image-blanket-sudo/nopasswd-all", "medium", "Dockerfile:3"),
    ]


def test_grant_before_the_install_fires(tmp_path: Path) -> None:
    assert len(_run(tmp_path, _FROM + _GRANT + _AGENT)) == 1


@pytest.mark.parametrize("name", [".devcontainer/Dockerfile", "docker/Dockerfile.agent", "agent.dockerfile"])
def test_dockerfile_names_agents_use_fire(tmp_path: Path, name: str) -> None:
    assert len(_run(tmp_path, _FROM + _AGENT + _GRANT, name)) == 1


@pytest.mark.parametrize("grant", [
    # spellings taken from public agent images
    'RUN echo "node ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers',
    "RUN echo $USERNAME ALL=\\(root\\) NOPASSWD:ALL > /etc/sudoers.d/$USERNAME",
    "RUN printf 'coder ALL=(ALL) NOPASSWD: ALL\\n' > /etc/sudoers.d/coder",
    'RUN echo "user ALL=(ALL:ALL) NOPASSWD: ALL" >> /etc/sudoers',
    'RUN echo "$LOCAL_USER ALL=NOPASSWD: ALL" >> /etc/sudoers',
    "RUN echo '%sudo ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers",
    "RUN sed -i 's/%sudo.*ALL/%sudo ALL=(ALL:ALL) NOPASSWD:ALL/' /etc/sudoers",
    "RUN echo 'a ALL=(ALL) NOPASSWD:ALL' | sudo EDITOR='tee -a' visudo",
    "RUN echo 'a ALL=(ALL) NOPASSWD:SETENV: ALL' > /etc/sudoers.d/a",
    "RUN echo 'a ALL=(app,root) NOPASSWD: ALL' > /etc/sudoers.d/a",
    "RUN useradd a \\\n  # why\n  && echo 'a ALL=(ALL) NOPASSWD:ALL' \\\n  > /etc/sudoers.d/a",
    "RUN <<EOF\nuseradd a\necho 'a ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/a\nEOF",
])
def test_blanket_grant_spellings_fire(tmp_path: Path, grant: str) -> None:
    assert len(_run(tmp_path, _FROM + _AGENT + grant + "\n")) == 1


@pytest.mark.parametrize("grant", [
    # the scoped grant the reference devcontainer uses, and the fix this guard asks for
    'RUN echo "node ALL=(root) NOPASSWD: /usr/local/bin/init-firewall.sh" > /etc/sudoers.d/node-firewall',
    'RUN echo "agent ALL=(ALL) NOPASSWD: /usr/bin/apt-get, /usr/bin/apt" >> /etc/sudoers',
    # cannot become root
    'RUN echo "eval ALL=(vproxy) NOPASSWD: ALL" > /etc/sudoers.d/eval',
    'RUN echo "%wheel ALL=(:no-internet) NOPASSWD: ALL" > /etc/sudoers.d/net',
    # asks for a password
    'RUN echo "node ALL=(ALL) ALL" > /etc/sudoers.d/node',
    # writes nothing to sudoers, deletes the rule, or is a comment
    'RUN echo "node ALL=(ALL) NOPASSWD:ALL is not granted here"',
    "RUN sed -i '/node ALL=(ALL) NOPASSWD:ALL/d' /etc/sudoers",
    "# RUN echo 'node ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/node",
    "RUN true \\\n  # echo 'node ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/node\n  && true",
])
def test_scoped_or_absent_grant_is_silent(tmp_path: Path, grant: str) -> None:
    assert _run(tmp_path, _FROM + _AGENT + grant + "\n") == []


@pytest.mark.parametrize("install", [
    "RUN curl -fsSL https://claude.ai/install.sh | bash",
    "RUN npm i -g @openai/codex@0.60.0",
    "RUN npm i -g @google/gemini-cli",
    "RUN npm i -g opencode-ai",
    "RUN pip install aider-chat",
])
def test_each_agent_cli_fires(tmp_path: Path, install: str) -> None:
    assert len(_run(tmp_path, _FROM + install + "\n" + _GRANT)) == 1


@pytest.mark.parametrize("other", [
    "RUN npm install -g typescript",
    "RUN npm install @openai/codex-sdk",
    "# RUN npm install -g @anthropic-ai/claude-code",
    "ENV DOCS=https://claude.ai/install.sh",
])
def test_blanket_sudo_without_an_agent_is_silent(tmp_path: Path, other: str) -> None:
    """A build or dev image with passwordless sudo and no agent is outside this rule."""
    assert _run(tmp_path, _FROM + other + "\n" + _GRANT) == []


def test_halves_in_unrelated_stages_are_silent(tmp_path: Path) -> None:
    text = "FROM debian AS build\n" + _GRANT + "FROM node:22\n" + _AGENT + "COPY --from=build /out /out\n"
    assert _run(tmp_path, text) == []


@pytest.mark.parametrize("text", [
    "FROM node:22 AS Base\n" + _GRANT + "FROM base\n" + _AGENT,
    "FROM --platform=linux/amd64 node:22 AS base\n" + _AGENT + "FROM base AS dev\n" + _GRANT + "FROM base\n",
    "FROM node AS a\n" + _GRANT + "FROM a AS b\nRUN true\nFROM b\n" + _AGENT,
])
def test_halves_joined_through_a_base_stage_fire(tmp_path: Path, text: str) -> None:
    assert len(_run(tmp_path, text)) == 1


def test_one_grant_shared_by_two_agent_stages_is_one_finding(tmp_path: Path) -> None:
    text = "FROM node AS base\n" + _GRANT + "FROM base AS a\n" + _AGENT + "FROM base AS b\n" + _AGENT
    assert len(_run(tmp_path, text)) == 1


def test_a_removed_grant_is_silent_and_a_later_one_fires(tmp_path: Path) -> None:
    text = _FROM + _GRANT + _AGENT + "RUN apt-get update && rm -f /etc/sudoers.d/node\n"
    assert _run(tmp_path, text) == []
    assert [f.location for f in _run(tmp_path, text + _GRANT)] == ["Dockerfile:5"]


@pytest.mark.parametrize("path", [
    "/etc/sudoers.d/README", "/etc/sudoers.d/node.bak", "/etc/sudoers.dpkg-dist", "/etc/sudoers.d/no", "/etc/sudoers",
    '/etc/sudoers.d/"README"', '/etc/sudoers.d/"$OTHER"',
])
def test_removing_another_sudoers_file_leaves_the_grant(tmp_path: Path, path: str) -> None:
    assert len(_run(tmp_path, _FROM + _GRANT + _AGENT + f"RUN rm -f {path}\n")) == 1


@pytest.mark.parametrize("path", [
    "/etc/sudoers.d/node", '"/etc/sudoers.d/node"', "/etc/sudoers.d/*", "/etc/sudoers.d", "/etc/sudoers.d/",
    "/etc/sudoers.d/README /etc/sudoers.d/node",
])
def test_removing_the_granted_file_is_silent(tmp_path: Path, path: str) -> None:
    assert _run(tmp_path, _FROM + _GRANT + _AGENT + f"RUN rm -rf {path}\n") == []


def test_removing_one_of_two_grants_reports_the_other(tmp_path: Path) -> None:
    other = "RUN echo 'dev ALL=(ALL) NOPASSWD:ALL' | tee /etc/sudoers.d/${DEV}\n"
    text = _FROM + _GRANT + other + _AGENT
    assert [f.location for f in _run(tmp_path, text + "RUN rm /etc/sudoers.d/node\n")] == ["Dockerfile:3"]
    assert [f.location for f in _run(tmp_path, text + "RUN rm /etc/sudoers.d/$DEV\n")] == ["Dockerfile:2"]
    assert _run(tmp_path, text + "RUN apt-get purge -y sudo\n") == []


def test_a_partly_quoted_path_is_one_path(tmp_path: Path) -> None:
    grant = "RUN echo 'x ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/\"$USERNAME\"\n"
    assert _run(tmp_path, _FROM + grant + _AGENT + "RUN rm /etc/sudoers.d/$USERNAME\n") == []
    assert len(_run(tmp_path, _FROM + grant + _AGENT + "RUN rm /etc/sudoers.d/node\n")) == 1


def test_a_rule_put_in_by_sed_is_not_filed_under_another_file(tmp_path: Path) -> None:
    sed = "RUN sed -i 's/%sudo.*/%sudo ALL=(ALL) NOPASSWD:ALL/' /etc/sudoers"
    lecture = " && echo 'Defaults lecture=never' > /etc/sudoers.d/lecture\n"
    assert len(_run(tmp_path, _FROM + sed + lecture + _AGENT + "RUN rm /etc/sudoers.d/lecture\n")) == 1
    plain = "RUN sed -i 's/a/b/' /etc/sudoers && echo 'n ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/n\n"
    assert _run(tmp_path, _FROM + plain + _AGENT + "RUN rm /etc/sudoers.d/n\n") == []


@pytest.mark.parametrize("run", [
    "echo rm /etc/sudoers.d/node", 'echo "rm /etc/sudoers.d/node"', "true # rm /etc/sudoers.d/node",
    'echo "to revoke: cd /; rm /etc/sudoers.d/node"', 'echo "revoke later (rm /etc/sudoers.d/node)"',
    "true # later; rm /etc/sudoers.d/node",
])
def test_rm_that_is_only_text_leaves_the_grant(tmp_path: Path, run: str) -> None:
    assert len(_run(tmp_path, _FROM + _GRANT + _AGENT + f"RUN {run}\n")) == 1


@pytest.mark.parametrize("run", [
    "if [ -f /x ]; then rm /etc/sudoers.d/node; fi",
    "for f in a b; do rm -f /etc/sudoers.d/node; done",
    "true || rm /etc/sudoers.d/node",
    "sudo rm /etc/sudoers.d/node",
    "/bin/rm /etc/sudoers.d/node",
    "sudo /usr/bin/rm /etc/sudoers.d/node",
    "command rm /etc/sudoers.d/node",
    "bash -lc 'rm /etc/sudoers.d/node'",
    "--mount=type=cache,target=/x rm /etc/sudoers.d/node",
    "apt-get clean \\\n  && rm /etc/sudoers.d/node",
    "<<EOF\nset -e\nrm /etc/sudoers.d/node\nEOF",
])
def test_rm_as_a_command_clears_the_grant(tmp_path: Path, run: str) -> None:
    assert _run(tmp_path, _FROM + _GRANT + _AGENT + f"RUN {run}\n") == []


def test_a_grant_removed_by_its_own_run_is_silent(tmp_path: Path) -> None:
    temporary = _GRANT.rstrip("\n") + " && make install && rm /etc/sudoers.d/node\n"
    assert _run(tmp_path, _FROM + _AGENT + temporary) == []
    renewed = "RUN rm -f /etc/sudoers.d/node && " + _GRANT.removeprefix("RUN ")
    assert [f.location for f in _run(tmp_path, _FROM + _AGENT + _GRANT + renewed)] == ["Dockerfile:4"]


_RULE = "echo 'node ALL=(ALL) NOPASSWD:ALL'"
_FILE = "/etc/sudoers.d/node"


@pytest.mark.parametrize("run", [
    f"{_RULE} > {_FILE} && visudo -cf {_FILE} || rm {_FILE}",
    f"{_RULE} > {_FILE} && chmod 0440 {_FILE} && visudo -cf {_FILE} || (rm -f {_FILE} && exit 1)",
    f"{_RULE} > {_FILE}; if ! visudo -c; then rm {_FILE}; exit 1; fi",
    f"{_RULE} > {_FILE} && visudo -c || {{ rm {_FILE}; false; }}",
    f"{_RULE} > /tmp/r && rm -f {_FILE} && install -m 0440 /tmp/r {_FILE}",
    f"rule='node ALL=(ALL) NOPASSWD:ALL'; rm -f /etc/sudoers.d/*; echo \"$rule\" > {_FILE}",
])
def test_a_removal_that_may_not_happen_leaves_the_grant(tmp_path: Path, run: str) -> None:
    assert len(_run(tmp_path, _FROM + _AGENT + f"RUN {run}\n")) == 1


def test_grants_past_the_cap_are_not_hidden_by_removing_the_first_ones(tmp_path: Path) -> None:
    many = "".join(_GRANT.replace(_FILE, f"/etc/sudoers.d/d{i}") for i in range(100))
    gone = "RUN rm " + " ".join(f"/etc/sudoers.d/d{i}" for i in range(100)) + "\n"
    assert _run(tmp_path, _FROM + _AGENT + many + gone) == []
    assert len(_run(tmp_path, _FROM + _AGENT + many + _GRANT + gone)) == 1
    assert _run(tmp_path, _FROM + _AGENT + many + _GRANT + "RUN apt-get purge -y sudo\n") == []


@pytest.mark.parametrize("word", ["apt ", "apt-get remove ", "remove "])
def test_scan_stays_linear_on_repeated_package_words(tmp_path: Path, word: str) -> None:
    from agentsec.guards.agent_image_blanket_sudo import _removes_sudo

    assert not _removes_sudo("apt-get " + word * 50)
    assert_growth(lambda n: _removes_sudo("apt-get " + word * n), [8_000, 16_000, 32_000, 64_000], expected="linear")


def test_scan_stays_linear_on_many_files_in_one_grant(tmp_path: Path) -> None:
    from agentsec.guards.agent_image_blanket_sudo import _after_run

    def work(n: int) -> None:
        write = " && ".join(f"{_RULE} > /etc/sudoers.d/f{i}" for i in range(n))
        grants = _after_run((), 1, 1, f"RUN {write}")
        assert _after_run(grants, 2, 2, "RUN rm " + " ".join(f"/etc/sudoers.d/f{i}" for i in range(n))) == ()

    assert_growth(work, [1_000, 2_000, 4_000, 8_000], expected="linear")


def test_a_build_stage_that_holds_both_fires(tmp_path: Path) -> None:
    """Not shipped, but the agent can still be run there."""
    text = "FROM node AS b\n" + _GRANT + _AGENT + "FROM node\nCOPY --from=b /x /x\n"
    assert [f.location for f in _run(tmp_path, text)] == ["Dockerfile:2"]


def test_pragma_reaches_its_own_instruction_only(tmp_path: Path) -> None:
    pragma = "# security: allow-agent-image-blanket-sudo\n"
    assert _run(tmp_path, _FROM + _AGENT + pragma + _GRANT) == []
    inside = "RUN true \\\n  " + pragma + "  && echo 'a ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/a\n"
    assert _run(tmp_path, _FROM + _AGENT + inside) == []
    assert len(_run(tmp_path, pragma + _FROM + _AGENT + _GRANT)) == 1


def test_scan_stays_linear_on_chained_stages(tmp_path: Path) -> None:
    def scan(n: int) -> None:
        body = "FROM node AS s0\n" + _GRANT + "".join(f"FROM s{i} AS s{i + 1}\nRUN true\n" for i in range(n))
        assert len(_run(tmp_path, body + _AGENT)) == 1

    assert_growth(scan, [1000, 2000, 4000, 8000], expected="linear")


def test_scan_stays_linear_on_a_run_of_spaces_after_tee(tmp_path: Path) -> None:
    def scan(n: int) -> None:
        grant = "RUN echo 'a ALL=(ALL) NOPASSWD:ALL' | tee" + " " * n + "x /etc/sudoers.d/a\n"
        assert len(_run(tmp_path, _FROM + _AGENT + grant)) == 1

    assert_growth(scan, [20000, 40000, 80000, 160000], expected="linear")


def test_scan_stays_linear_on_many_grants_and_removals(tmp_path: Path) -> None:
    def scan(n: int) -> None:
        body = _GRANT * n + "RUN rm /etc/sudoers.d/other\n" * n
        assert len(_run(tmp_path, _FROM + _AGENT + body)) == 1

    assert_growth(scan, [500, 1000, 2000, 4000], expected="linear")
