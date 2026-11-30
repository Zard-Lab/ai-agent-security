---
type: Guard
title: "cloudfront-viewer-protocol-allow-all"
description: "CloudFront cache behavior allows plain-HTTP viewer connections."
timestamp: "2026-11-21T12:00:00+08:00"
guard_id: "cloudfront-viewer-protocol-allow-all"
checklist_section: ["6a"]
standards: ["CWE-319", "OWASP:A02"]
---

# CloudFront cache behavior allows plain-HTTP viewer connections

## The threat

`viewer_protocol_policy = "allow-all"` makes CloudFront answer plain HTTP as well as HTTPS, so cookies, API tokens and model responses can cross the network in the clear and be rewritten by an on-path attacker. CWE-319, OWASP:A02.

Mined from the AWS Foundational Security Best Practices Sentinel policy set (`cloudfront-should-require-encryption-in-transit`).

## Why this guard fits the stack

The bad pattern in a FastAPI + LLM/RAG deployment:

```hcl
resource "aws_cloudfront_distribution" "site" {
  default_cache_behavior {
    viewer_protocol_policy = "allow-all"
  }
}
```

## Detection design

1. `applies()` gate: `"terraform" in profile.features`; scans `.tf` files, skipping non-product paths.
2. `iter_terraform_resources()` isolates each `aws_cloudfront_distribution`; the comment-blanked `terraform_code_view()` is searched for `viewer_protocol_policy = "allow-all"`.
3. A match counts only when its nearest enclosing block is a `default_cache_behavior` or `ordered_cache_behavior` (brace depth check), so a same-named attribute elsewhere is ignored.
4. One MEDIUM finding per offending cache behavior; `redirect-to-https`, `https-only` and variables are silent.
5. Pragma: `# security: allow-cloudfront-allow-all` anywhere in the resource block.
6. Rule `cloudfront-viewer-protocol-allow-all/allow-all`, standards `["OWASP:A02", "CWE-319"]`.

## When NOT to flag

- `redirect-to-https` or `https-only`.
- A distribution that intentionally serves public static content over HTTP, suppressed with the pragma.

## Tests

`test_cloudfront_*` in `tests/guards/test_cloudfront_viewer_protocol_allow_all.py`: default and ordered behaviors fire, one finding per behavior, HTTPS policies silent, variable silent, commented value silent, outside a cache behavior silent, nested block before the attribute still fires, pragma, unrelated resource, `applies()` gate.

## Known bypasses

- `viewer_protocol_policy = var.policy` resolving to `allow-all`.
- Distributions defined in a module: only literal resources are read.

## What this guard does NOT prove

A silent guard does not confirm the applied infrastructure matches the source (drift), or that a
resource provisioned outside Terraform is configured safely. This is a source-only check.

# Examples

```hcl
# Flags
resource "aws_cloudfront_distribution" "d" {
  default_cache_behavior {
    viewer_protocol_policy = "allow-all"
  }
}

# Silent
resource "aws_cloudfront_distribution" "d" {
  default_cache_behavior {
    viewer_protocol_policy = "redirect-to-https"
  }
}
```

# Citations

[1] agentsec checklist item `6a-cloudfront-viewer-protocol-allow-all` (§6a)
[2] CWE-319
[3] OWASP:A02
