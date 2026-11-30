from __future__ import annotations

from agentsec.guards.ecs_task_definition_privileged import EcsTaskDefinitionPrivilegedGuard
from tests.guards._common import *  # noqa: F401,F403

_RULE = "ecs-task-definition-privileged/privileged-container"


def _run(tmp_path: Path, tf: str) -> list:
    (tmp_path / "main.tf").write_text(tf, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    return EcsTaskDefinitionPrivilegedGuard().run(tmp_path, profile)


def _jsonencode(*container_lines: str) -> str:
    body = "".join(f"    {ln}\n" for ln in container_lines)
    return (
        'resource "aws_ecs_task_definition" "t" {\n'
        '  family = "t"\n'
        "  container_definitions = jsonencode([{\n"
        '    name  = "a"\n'
        '    image = "x"\n'
        f"{body}"
        "  }])\n"
        "}\n"
    )


def test_ecs_privileged_flags_jsonencode_form(tmp_path: Path) -> None:
    findings = _run(tmp_path, _jsonencode("privileged = true"))
    assert [f.rule for f in findings] == [_RULE]
    assert findings[0].severity == "high"
    assert findings[0].location.endswith("main.tf:6")


def test_ecs_privileged_flags_heredoc_json(tmp_path: Path) -> None:
    tf = (
        'resource "aws_ecs_task_definition" "t" {\n'
        '  family = "t"\n'
        "  container_definitions = <<DEFINITION\n"
        '[{"name": "a", "image": "x", "privileged": true}]\n'
        "DEFINITION\n"
        "}\n"
    )
    findings = _run(tmp_path, tf)
    assert [f.rule for f in findings] == [_RULE]
    assert findings[0].location.endswith("main.tf:4")


def test_ecs_privileged_flags_quoted_json_string(tmp_path: Path) -> None:
    tf = (
        'resource "aws_ecs_task_definition" "t" {\n'
        '  container_definitions = "[{\\"name\\":\\"a\\",\\"privileged\\": true}]"\n'
        "}\n"
    )
    assert [f.rule for f in _run(tmp_path, tf)] == [_RULE]


def test_ecs_privileged_flags_when_not_the_first_container(tmp_path: Path) -> None:
    tf = (
        'resource "aws_ecs_task_definition" "t" {\n'
        "  container_definitions = jsonencode([\n"
        '    { name = "a", image = "x" },\n'
        '    { name = "b", image = "y", privileged = true },\n'
        "  ])\n"
        "}\n"
    )
    assert [f.rule for f in _run(tmp_path, tf)] == [_RULE]


def test_ecs_privileged_false_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, _jsonencode("privileged = false")) == []
    assert _run(tmp_path, _jsonencode("privileged = var.priv")) == []


def test_ecs_privileged_word_in_comment_silent(tmp_path: Path) -> None:
    tf = _jsonencode("# privileged = true", "privileged = false")
    assert _run(tmp_path, tf) == []


def test_ecs_privileged_in_name_not_confused(tmp_path: Path) -> None:
    assert _run(tmp_path, _jsonencode('name_privileged = "true"')) == []
    assert _run(tmp_path, _jsonencode('environment = [{ name = "privileged", value = "true" }]')) == []


def test_ecs_privileged_pragma_silences(tmp_path: Path) -> None:
    tf = _jsonencode("privileged = true # security: allow-ecs-privileged")
    assert _run(tmp_path, tf) == []


def test_ecs_privileged_unrelated_resource_silent(tmp_path: Path) -> None:
    tf = 'resource "aws_ecs_service" "s" {\n  privileged = true\n}\n'
    assert _run(tmp_path, tf) == []


def test_ecs_privileged_applies_gate(tmp_path: Path) -> None:
    g = EcsTaskDefinitionPrivilegedGuard()
    assert not g.applies(mkprofile(tmp_path, features=set(), python_dirs=["."]))
    assert g.applies(mkprofile(tmp_path, features={"terraform"}, python_dirs=["."]))
