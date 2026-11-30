from __future__ import annotations

from agentsec.guards.apigateway_route_no_authorization import (
    ApigatewayRouteNoAuthorizationGuard,
)
from tests.guards._common import *  # noqa: F401,F403

_V2 = "apigateway-route-no-authorization/route-no-authorization"
_V1 = "apigateway-route-no-authorization/method-no-authorization"


def _run(tmp_path: Path, tf: str) -> list:
    (tmp_path / "main.tf").write_text(tf, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    return ApigatewayRouteNoAuthorizationGuard().run(tmp_path, profile)


def _route(*lines: str, key: str = "POST /chat") -> str:
    body = "".join(f"  {ln}\n" for ln in lines)
    return (
        'resource "aws_apigatewayv2_route" "r" {\n'
        "  api_id    = aws_apigatewayv2_api.api.id\n"
        f'  route_key = "{key}"\n'
        f"{body}}}\n"
    )


def _method(*lines: str, http_method: str = "POST") -> str:
    body = "".join(f"  {ln}\n" for ln in lines)
    return (
        'resource "aws_api_gateway_method" "m" {\n'
        "  rest_api_id = aws_api_gateway_rest_api.api.id\n"
        f'  http_method = "{http_method}"\n'
        f"{body}}}\n"
    )


def test_apigw_v2_route_without_authorization_type_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, _route())
    assert [f.rule for f in findings] == [_V2]
    assert findings[0].severity == "high"


def test_apigw_v2_route_explicit_none_fires(tmp_path: Path) -> None:
    assert [f.rule for f in _run(tmp_path, _route('authorization_type = "NONE"'))] == [_V2]


def test_apigw_v2_route_with_auth_silent(tmp_path: Path) -> None:
    for auth in ("JWT", "AWS_IAM", "CUSTOM"):
        assert _run(tmp_path, _route(f'authorization_type = "{auth}"')) == []
    assert _run(tmp_path, _route("authorization_type = var.auth")) == []


def test_apigw_v2_options_route_and_api_key_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, _route(key="OPTIONS /{proxy+}")) == []
    assert _run(tmp_path, _route("api_key_required = true")) == []


def test_apigw_v2_commented_auth_does_not_suppress(tmp_path: Path) -> None:
    assert [f.rule for f in _run(tmp_path, _route('# authorization_type = "JWT"'))] == [_V2]


def test_apigw_v1_method_none_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, _method('authorization = "NONE"'))
    assert [f.rule for f in findings] == [_V1]


def test_apigw_v1_method_with_auth_or_options_or_api_key_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, _method('authorization = "COGNITO_USER_POOLS"')) == []
    assert _run(tmp_path, _method('authorization = "AWS_IAM"')) == []
    assert _run(tmp_path, _method('authorization = "NONE"', http_method="OPTIONS")) == []
    assert _run(tmp_path, _method('authorization = "NONE"', "api_key_required = true")) == []
    assert _run(tmp_path, _method("authorization = var.auth")) == []


def test_apigw_pragma_silences(tmp_path: Path) -> None:
    assert _run(tmp_path, _route("# security: allow-apigateway-no-auth")) == []
    tf = _method('authorization = "NONE"', "# security: allow-apigateway-no-auth")
    assert _run(tmp_path, tf) == []


def test_apigw_unrelated_resource_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n') == []


def test_apigw_applies_gate(tmp_path: Path) -> None:
    g = ApigatewayRouteNoAuthorizationGuard()
    assert not g.applies(mkprofile(tmp_path, features=set(), python_dirs=["."]))
    assert g.applies(mkprofile(tmp_path, features={"terraform"}, python_dirs=["."]))
