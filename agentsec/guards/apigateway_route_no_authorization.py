"""Guard: Terraform API Gateway route / method with no authorization (checklist §6a).

    resource "aws_apigatewayv2_route" "chat" {
      api_id    = aws_apigatewayv2_api.api.id
      route_key = "POST /chat"
      target    = "integrations/${aws_apigatewayv2_integration.chat.id}"
      # authorization_type defaults to "NONE": anyone on the internet can call this route
    }

    resource "aws_api_gateway_method" "chat" {
      rest_api_id   = aws_api_gateway_rest_api.api.id
      resource_id   = aws_api_gateway_resource.chat.id
      http_method   = "POST"
      authorization = "NONE"
    }

An API Gateway route or method with authorization `NONE` hands its integration (a Lambda tool
runner, an LLM proxy, a backend service) to every caller on the internet with no identity check.
CWE-306 (Missing Authentication for Critical Function), OWASP:A01.

Mined from the AWS Foundational Security Best Practices Sentinel set's
`api-gateway-routes-should-specify-an-authorization-type` (v2 routes). The REST (v1)
`aws_api_gateway_method` form is an extension of the same idea.

Fires HIGH on:

- `aws_apigatewayv2_route` whose `authorization_type` is absent (the provider default is
  `"NONE"`) or the literal `"NONE"`;
- `aws_api_gateway_method` whose `authorization` is the literal `"NONE"`.

Silent for a CORS preflight (`OPTIONS` route key / `http_method = "OPTIONS"`), for a route that
sets `api_key_required = true` (a key is a weak but real gate), and for a non-literal value (a
variable cannot be proven either way). A deliberately public endpoint (health check, webhook
verified in the handler) takes `# security: allow-apigateway-no-auth` anywhere in the resource
block.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    is_nonproduct_path,
    iter_files,
    iter_terraform_resources,
    literal_bool_state,
    pragma_present,
    read,
    rel,
    terraform_code_view,
    top_level_attribute_text,
)

_AUTH_TYPE = re.compile(
    r'(?m)^[ \t]*authorization_type[ \t]*=[ \t]*(?:"(?P<lit>[^"$\n]*)"|(?P<expr>\S.*))$'
)
_AUTHORIZATION = re.compile(
    r'(?m)^[ \t]*authorization[ \t]*=[ \t]*(?:"(?P<lit>[^"$\n]*)"|(?P<expr>\S.*))$'
)
_ROUTE_KEY_OPTIONS = re.compile(r'(?m)^[ \t]*route_key[ \t]*=[ \t]*"OPTIONS\b', re.IGNORECASE)
_HTTP_METHOD_OPTIONS = re.compile(r'(?m)^[ \t]*http_method[ \t]*=[ \t]*"OPTIONS"', re.IGNORECASE)
_PRAGMA = re.compile(r"#\s*security:\s*allow-apigateway-no-auth")

_STANDARDS = ["OWASP:A01", "CWE-306"]
_RULE_V2 = "apigateway-route-no-authorization/route-no-authorization"
_RULE_V1 = "apigateway-route-no-authorization/method-no-authorization"


class ApigatewayRouteNoAuthorizationGuard(Guard):
    id = "apigateway-route-no-authorization"
    title = "API Gateway route or method has no authorization"
    area = "Cloud & IaC"

    canary_plant = CanaryPlant(
        files={
            "apigateway_no_auth.tf": (
                'resource "aws_apigatewayv2_route" "no_auth_canary" {\n'
                "  api_id    = aws_apigatewayv2_api.no_auth_canary.id\n"
                '  route_key = "POST /chat"\n'
                '  target    = "integrations/abc123"\n'
                "}\n"
                "\n"
                'resource "aws_api_gateway_method" "no_auth_canary" {\n'
                "  rest_api_id   = aws_api_gateway_rest_api.no_auth_canary.id\n"
                "  resource_id   = aws_api_gateway_resource.no_auth_canary.id\n"
                '  http_method   = "POST"\n'
                '  authorization = "NONE"\n'
                "}\n"
            ),
        },
        expects=frozenset({_RULE_V2, _RULE_V1}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "terraform" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".tf",)):
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            out.extend(self._scan(root, f))
        return out

    def _scan(self, root: Path, f: Path) -> list[Finding]:
        out: list[Finding] = []
        for rtype, name, start, body in iter_terraform_resources(read(f)):
            if rtype not in ("aws_apigatewayv2_route", "aws_api_gateway_method"):
                continue
            body_text = "\n".join(line for _, line in body)
            if pragma_present(_PRAGMA, body_text, dialect="hcl"):
                continue
            attrs = top_level_attribute_text(terraform_code_view(body_text))
            if literal_bool_state("api_key_required", attrs) == "true":
                continue
            if rtype == "aws_apigatewayv2_route":
                if _ROUTE_KEY_OPTIONS.search(attrs):
                    continue
                m = _AUTH_TYPE.search(attrs)
                if m is not None and (m.group("expr") or m.group("lit") != "NONE"):
                    continue
                rule = _RULE_V2
                what = (
                    "has no `authorization_type` (the provider default is `\"NONE\"`)"
                    if m is None
                    else 'sets `authorization_type = "NONE"`'
                )
            else:
                if _HTTP_METHOD_OPTIONS.search(attrs):
                    continue
                m = _AUTHORIZATION.search(attrs)
                if m is None or m.group("expr") or m.group("lit") != "NONE":
                    continue
                rule = _RULE_V1
                what = 'sets `authorization = "NONE"`'
            out.append(
                Finding(
                    check_id=self.id,
                    severity="high",
                    title=self.title,
                    location=f"{rel(root, f)}:{start}",
                    message=(
                        f"`{rtype}.{name}` {what} — anyone on the internet can call the "
                        "backing integration (a Lambda, LLM proxy or service) with no "
                        "identity check."
                    ),
                    remediation=(
                        "Set `authorization_type` / `authorization` to `JWT`, `AWS_IAM` or "
                        "`CUSTOM` with an `authorizer_id`. Suppress a deliberately public "
                        "endpoint with `# security: allow-apigateway-no-auth` anywhere in the "
                        "resource block."
                    ),
                    rule=rule,
                    standards=list(_STANDARDS),
                )
            )
        return out
