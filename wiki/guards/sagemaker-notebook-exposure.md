---
type: Guard
title: "sagemaker-notebook-exposure"
description: "SageMaker notebook root access / direct internet, or model without network isolation."
timestamp: "2026-11-21T12:00:00+08:00"
guard_id: "sagemaker-notebook-exposure"
checklist_section: ["7"]
standards: ["CWE-250", "OWASP:A05"]
---

# SageMaker notebook root access / direct internet, or model without network isolation

## The threat

SageMaker notebook instances default to `root_access = "Enabled"` and `direct_internet_access = "Enabled"`: every user is root and the notebook holds a route to the internet outside the VPC, an exfiltration path for datasets and weights. A model defaults to `enable_network_isolation = false`, so its container can call out. CWE-250 / CWE-284, OWASP:A05.

Mined from the AWS Foundational Security Best Practices Sentinel policy set (`sagemaker-notebook-instance-root-access-check`, `sagemaker-notebook-no-direct-internet-access`, `sagemaker-models-should-block-inbound-traffic`).

## Why this guard fits the stack

The bad pattern in a FastAPI + LLM/RAG deployment:

```hcl
resource "aws_sagemaker_notebook_instance" "dev" {
  name          = "dev"
  instance_type = "ml.t3.medium"
  role_arn      = aws_iam_role.sm.arn
}
```

## Detection design

1. `applies()` gate: `"terraform" in profile.features`; scans `.tf` files, skipping non-product paths.
2. `iter_terraform_resources()` isolates `aws_sagemaker_notebook_instance` and `aws_sagemaker_model`; attributes are read from `top_level_attribute_text()` of the comment-blanked view.
3. Rule `root-access`: `root_access` absent or any literal other than `"Disabled"`.
4. Rule `direct-internet-access`: `direct_internet_access` absent or any literal other than `"Disabled"`.
5. Rule `model-network-isolation`: `enable_network_isolation` absent or `false` (via `literal_bool_state`).
6. A non-literal value (variable, reference) stays silent. All three rules are MEDIUM and independent.
7. Pragma: `# security: allow-sagemaker-exposure` anywhere in the resource block.

## When NOT to flag

- A notebook with both attributes `"Disabled"`; a model with `enable_network_isolation = true`.
- A model that must download artifacts at start-up (network isolation breaks it): suppress with the pragma.

## Tests

`test_sagemaker_*` in `tests/guards/test_sagemaker_notebook_exposure.py`: defaults fire both notebook rules, explicit Enabled fires, hardened silent, rules independent, variables silent, commented Disabled does not suppress, tag named like the attribute not confused, model default/false fires, true/variable silent, pragma, unrelated resource, `applies()` gate.

## Known bypasses

- Values supplied by variables or modules that resolve to the unsafe setting: not proven either way.
- `aws_sagemaker_notebook_instance` created through a module: only literal resources are read.

## What this guard does NOT prove

A silent guard does not confirm the applied infrastructure matches the source (drift), or that a
resource provisioned outside Terraform is configured safely. This is a source-only check.

# Examples

```hcl
# Flags
resource "aws_sagemaker_model" "m" {
  name = "m"
}

# Silent
resource "aws_sagemaker_model" "m" {
  name                     = "m"
  enable_network_isolation = true
}
```

# Citations

[1] agentsec checklist item `7-sagemaker-notebook-exposure` (§7)
[2] CWE-250
[3] OWASP:A05
