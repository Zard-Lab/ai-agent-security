---
type: Guard
title: "ec2-imdsv2-not-required"
description: "EC2 instance / launch template does not require IMDSv2."
timestamp: "2026-11-21T12:00:00+08:00"
guard_id: "ec2-imdsv2-not-required"
checklist_section: ["6c"]
standards: ["CWE-918", "OWASP:A05"]
---

# EC2 instance / launch template does not require IMDSv2

## The threat

The instance metadata service hands the instance role's temporary credentials to anything that can reach `169.254.169.254`. IMDSv1 answers a plain GET, so one SSRF bug in an app, or in an LLM agent's URL-fetch tool, is enough to steal them. IMDSv2 needs a PUT-issued session token a plain SSRF cannot produce. CWE-918, OWASP:A05.

Mined from the AWS Foundational Security Best Practices Sentinel policy set (`ec2-metadata-imdsv2-required`, `ec2-launch-template-imdsv2-check`).

## Why this guard fits the stack

The bad pattern in a FastAPI + LLM/RAG deployment:

```hcl
resource "aws_instance" "app" {
  metadata_options {
    http_tokens = "optional"
  }
}
```

## Detection design

1. `applies()` gate: `"terraform" in profile.features`; scans `.tf` files, skipping non-product paths.
2. `iter_terraform_resources()` isolates each `aws_instance` / `aws_launch_template`; the block is read from `terraform_code_view()` (comments blanked, interpolations neutralised).
3. `metadata_options { ... }` is matched with a `[^{}]*` block regex; `http_tokens` is read as a literal or an expression.
4. Rule `tokens-optional` (HIGH): `http_tokens = "optional"`, or a `metadata_options` block that never sets it (provider default `optional`).
5. Rule `metadata-options-missing` (MEDIUM): no `metadata_options` block at all (launch template default is `optional`; an instance inherits an AMI/account default the repo cannot see).
6. Silent: `http_tokens = "required"`, `http_endpoint = "disabled"`, a non-literal value, `dynamic "metadata_options"`, an `aws_instance` with a `launch_template { }` block, and the whole repo when any `aws_ec2_instance_metadata_defaults` sets `http_tokens = "required"`.
7. Pragma: `# security: allow-ec2-imdsv1` anywhere in the resource block. Standards `["OWASP:A05", "CWE-918"]`.

## When NOT to flag

- `http_tokens = "required"`, or the account-level `aws_ec2_instance_metadata_defaults` default.
- An instance whose settings come from a referenced launch template.
- A deliberately IMDSv1 legacy host, suppressed with `# security: allow-ec2-imdsv1`.

## Tests

`test_imdsv2_*` in `tests/guards/test_ec2_imdsv2_not_required.py`: explicit optional, missing block (both resource types), block without `http_tokens`, required (silent), endpoint disabled / variable / dynamic (silent), launch_template block (silent), account default (silent) and an `optional` account default (does not suppress), commented `required` (does not suppress), pragma, unrelated resource, `applies()` gate.

## Known bypasses

- `http_tokens = var.tokens` that resolves to `optional` elsewhere: a variable is not proven either way.
- Instances created by an `aws_autoscaling_group` / `aws_launch_configuration`, or inside a module: only the literal resource bodies are read.

## What this guard does NOT prove

A silent guard does not confirm the applied infrastructure matches the source (drift), or that a
resource provisioned outside Terraform is configured safely. This is a source-only check.

# Examples

```hcl
# Flags
resource "aws_launch_template" "app" {
  name_prefix = "app"
}

# Silent
resource "aws_instance" "app" {
  metadata_options {
    http_tokens = "required"
  }
}
```

# Citations

[1] agentsec checklist item `6c-ec2-imdsv2-not-required` (§6c)
[2] CWE-918
[3] OWASP:A05
