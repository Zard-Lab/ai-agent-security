from __future__ import annotations

from agentsec.guards.lambda_permission_public_principal import (
    LambdaPermissionPublicPrincipalGuard,
)
from tests.guards._common import *  # noqa: F401,F403

_RULE = "lambda-permission-public-principal/wildcard-principal"


def _run(tmp_path: Path, tf: str) -> list:
    (tmp_path / "main.tf").write_text(tf, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    return LambdaPermissionPublicPrincipalGuard().run(tmp_path, profile)


def _perm(*lines: str, principal: str = '"*"') -> str:
    body = "".join(f"  {ln}\n" for ln in lines)
    return (
        'resource "aws_lambda_permission" "p" {\n'
        '  statement_id  = "Allow"\n'
        '  action        = "lambda:InvokeFunction"\n'
        "  function_name = aws_lambda_function.f.function_name\n"
        f"  principal     = {principal}\n"
        f"{body}"
        "}\n"
    )


def test_lambda_permission_flags_wildcard_principal(tmp_path: Path) -> None:
    findings = _run(tmp_path, _perm())
    assert [f.rule for f in findings] == [_RULE]
    assert findings[0].severity == "high"


def test_lambda_permission_flags_public_function_url(tmp_path: Path) -> None:
    findings = _run(tmp_path, _perm('function_url_auth_type = "NONE"'))
    assert [f.rule for f in findings] == [_RULE]


def test_lambda_permission_silent_on_service_principal_with_source_arn(tmp_path: Path) -> None:
    tf = _perm("source_arn = aws_api_gateway_rest_api.api.execution_arn", principal='"apigateway.amazonaws.com"')
    assert _run(tmp_path, tf) == []


def test_lambda_permission_silent_when_wildcard_is_narrowed(tmp_path: Path) -> None:
    for narrowing in (
        "source_arn = aws_sns_topic.t.arn",
        'source_account = "123456789012"',
        'principal_org_id = "o-abc123"',
    ):
        assert _run(tmp_path, _perm(narrowing)) == []


def test_lambda_permission_silent_on_variable_principal_and_service(tmp_path: Path) -> None:
    assert _run(tmp_path, _perm(principal="var.principal")) == []
    assert _run(tmp_path, _perm(principal='"events.amazonaws.com"')) == []


def test_lambda_permission_commented_narrowing_does_not_suppress(tmp_path: Path) -> None:
    findings = _run(tmp_path, _perm('# source_account = "123456789012"'))
    assert [f.rule for f in findings] == [_RULE]


def test_lambda_permission_commented_wildcard_is_not_a_finding(tmp_path: Path) -> None:
    tf = _perm(principal='"events.amazonaws.com"').replace(
        "  statement_id", '  # principal = "*"\n  statement_id'
    )
    assert _run(tmp_path, tf) == []


def test_lambda_permission_tag_value_star_not_confused(tmp_path: Path) -> None:
    tf = _perm("tags = {", '  principal = "*"', "}", principal='"events.amazonaws.com"')
    assert _run(tmp_path, tf) == []


def test_lambda_permission_pragma_silences(tmp_path: Path) -> None:
    assert _run(tmp_path, _perm("# security: allow-lambda-public-principal")) == []


def test_lambda_permission_unrelated_resource_silent(tmp_path: Path) -> None:
    tf = 'resource "aws_sns_topic" "t" {\n  principal = "*"\n}\n'
    assert _run(tmp_path, tf) == []


def test_lambda_permission_applies_gate(tmp_path: Path) -> None:
    g = LambdaPermissionPublicPrincipalGuard()
    assert not g.applies(mkprofile(tmp_path, features=set(), python_dirs=["."]))
    assert g.applies(mkprofile(tmp_path, features={"terraform"}, python_dirs=["."]))
