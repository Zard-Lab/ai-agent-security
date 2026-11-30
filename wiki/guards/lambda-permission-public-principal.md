---
type: Guard
title: "lambda-permission-public-principal"
description: "Lambda permission grants invocation to any AWS principal."
timestamp: "2026-11-21T12:00:00+08:00"
guard_id: "lambda-permission-public-principal"
checklist_section: ["6a"]
standards: ["CWE-284", "OWASP:A01"]
---

# Lambda permission grants invocation to any AWS principal

## The threat

An `aws_lambda_permission` with `principal = "*"` lets every AWS principal, and for a function URL with auth type `NONE` anyone at all, invoke the function with its execution role. A tool-runner Lambda becomes a public execution endpoint. CWE-284, OWASP:A01.

Mined from the AWS Foundational Security Best Practices Sentinel policy set (`lambda-function-public-access-prohibited`).

## Why this guard fits the stack

The bad pattern in a FastAPI + LLM/RAG deployment:

```hcl
resource "aws_lambda_permission" "open" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.tool.function_name
  principal     = "*"
}
```

## Detection design

1. `applies()` gate: `"terraform" in profile.features`; scans `.tf` files, skipping non-product paths.
2. `iter_terraform_resources()` isolates each `aws_lambda_permission`; `top_level_attribute_text()` of the comment-blanked view keeps only the resource's own attributes, so a `tags = { principal = "*" }` entry cannot match.
3. Fires when `principal` is the literal `"*"` and none of `source_arn`, `source_account`, `principal_org_id` is set (any value, including a variable, counts as narrowing).
4. Pragma: `# security: allow-lambda-public-principal` anywhere in the resource block.
5. Severity HIGH, rule `lambda-permission-public-principal/wildcard-principal`, standards `["OWASP:A01", "CWE-284"]`.

## When NOT to flag

- `principal = "apigateway.amazonaws.com"` (or any service) with a `source_arn`.
- A wildcard principal narrowed by `source_account` or `principal_org_id`.
- A deliberately public function URL, suppressed with the pragma.

## Tests

`test_lambda_permission_*` in `tests/guards/test_lambda_permission_public_principal.py`: wildcard fires, public function URL fires, service principal with `source_arn` silent, each narrowing attribute silent, variable/service principal silent, commented narrowing does not suppress, commented wildcard silent, tag value not confused, pragma, unrelated resource, `applies()` gate.

## Known bypasses

- `principal = var.principal` resolving to `"*"`: only the literal is matched.
- A permission added through `aws_lambda_function_url` auth type `NONE` alone, with no `aws_lambda_permission` resource.

## What this guard does NOT prove

A silent guard does not confirm the applied infrastructure matches the source (drift), or that a
resource provisioned outside Terraform is configured safely. This is a source-only check.

# Examples

```hcl
# Flags
resource "aws_lambda_permission" "open" {
  action        = "lambda:InvokeFunction"
  function_name = "f"
  principal     = "*"
}

# Silent
resource "aws_lambda_permission" "sns" {
  action        = "lambda:InvokeFunction"
  function_name = "f"
  principal     = "sns.amazonaws.com"
  source_arn    = aws_sns_topic.t.arn
}
```

# Citations

[1] agentsec checklist item `6a-lambda-permission-public-principal` (§6a)
[2] CWE-284
[3] OWASP:A01
