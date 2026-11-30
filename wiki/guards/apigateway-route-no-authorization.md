---
type: Guard
title: "apigateway-route-no-authorization"
description: "API Gateway route or method has no authorization."
timestamp: "2026-11-21T12:00:00+08:00"
guard_id: "apigateway-route-no-authorization"
checklist_section: ["6a"]
standards: ["CWE-306", "OWASP:A01"]
---

# API Gateway route or method has no authorization

## The threat

An API Gateway route or method with authorization `NONE` exposes its integration (a Lambda tool runner, an LLM proxy, a service) to every caller on the internet with no identity check. CWE-306, OWASP:A01.

Mined from the AWS Foundational Security Best Practices Sentinel policy set (`api-gateway-routes-should-specify-an-authorization-type`).

## Why this guard fits the stack

The bad pattern in a FastAPI + LLM/RAG deployment:

```hcl
resource "aws_apigatewayv2_route" "chat" {
  api_id    = aws_apigatewayv2_api.api.id
  route_key = "POST /chat"
  # authorization_type defaults to "NONE"
}
```

## Detection design

1. `applies()` gate: `"terraform" in profile.features`; scans `.tf` files, skipping non-product paths.
2. `aws_apigatewayv2_route`: fires when `authorization_type` is absent (provider default `NONE`) or the literal `"NONE"`; skipped for an `OPTIONS` route key.
3. `aws_api_gateway_method` (v1): fires when `authorization = "NONE"`; skipped for `http_method = "OPTIONS"`.
4. Both skipped when `api_key_required = true` or the value is a non-literal. Attributes come from `top_level_attribute_text()` of the comment-blanked view.
5. Pragma: `# security: allow-apigateway-no-auth` anywhere in the resource block.
6. Severity HIGH, rules `route-no-authorization` and `method-no-authorization`, standards `["OWASP:A01", "CWE-306"]`.

## When NOT to flag

- `authorization_type = "JWT"` / `AWS_IAM` / `CUSTOM`; CORS preflight `OPTIONS` routes.
- A public health or webhook route, suppressed with the pragma.

## Tests

`test_apigw_*` in `tests/guards/test_apigateway_route_no_authorization.py`: v2 absent and explicit NONE fire, each real auth type silent, variable silent, OPTIONS route and `api_key_required` silent, commented auth does not suppress, v1 NONE fires, v1 auth / OPTIONS / api key / variable silent, pragma, unrelated resource, `applies()` gate.

## Known bypasses

- `aws_api_gateway_method` authorization set through a variable or module.
- An authorizer attached at the API level only (`default_route_settings`) rather than the route.

## What this guard does NOT prove

A silent guard does not confirm the applied infrastructure matches the source (drift), or that a
resource provisioned outside Terraform is configured safely. This is a source-only check.

# Examples

```hcl
# Flags
resource "aws_api_gateway_method" "m" {
  rest_api_id   = aws_api_gateway_rest_api.api.id
  resource_id   = aws_api_gateway_resource.r.id
  http_method   = "POST"
  authorization = "NONE"
}

# Silent
resource "aws_apigatewayv2_route" "chat" {
  api_id             = aws_apigatewayv2_api.api.id
  route_key          = "POST /chat"
  authorization_type = "JWT"
  authorizer_id      = aws_apigatewayv2_authorizer.jwt.id
}
```

# Citations

[1] agentsec checklist item `6a-apigateway-route-no-authorization` (§6a)
[2] CWE-306
[3] OWASP:A01
