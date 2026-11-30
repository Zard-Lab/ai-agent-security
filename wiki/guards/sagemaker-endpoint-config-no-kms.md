---
type: Guard
title: "sagemaker-endpoint-config-no-kms"
description: "SageMaker endpoint configuration without a customer-managed encryption key."
timestamp: "2026-11-21T10:00:00+08:00"
guard_id: "sagemaker-endpoint-config-no-kms"
checklist_section: ["7"]
standards: ["CWE-1394", "OWASP:A02"]
---

# SageMaker endpoint configuration without a customer-managed encryption key

## The threat

An `aws_sagemaker_endpoint_configuration` without `kms_key_arn` has the storage volume
attached to its ML compute instances encrypted with an AWS-managed key. The volume is not
plaintext, so this is not a missing-encryption finding. The gap is key control: the account
has no independent control over, or audit trail for, who can decrypt the endpoint's data. It
sits in the same default-key family as `sagemaker-notebook-not-encrypted`,
`ecr-repository-not-kms-encrypted` and `secrets-manager-default-kms`, with the same mapping
(CWE-1394, OWASP:A02) and MEDIUM severity.

```hcl
resource "aws_sagemaker_endpoint_configuration" "inference" {
  name = "inference"
  production_variants {
    variant_name  = "primary"
    instance_type = "ml.m5.large"
  }
  # no kms_key_arn
}
```

Mined from KICS's `sagemaker_endpoint_configuration_encryption_disabled` query [4]. KICS rates
it HIGH; MEDIUM here because AWS-managed encryption is on by default.

## Detection design

1. `applies()` gate: `"terraform" in profile.features`.
2. `iter_terraform_resources()` isolates each `aws_sagemaker_endpoint_configuration`.
3. `kms_key_arn` counts as set only at the resource's own top level and only when its value is
   not `""` or `null`. A `kms_key_arn` inside `data_capture_config { }` encrypts captured data,
   not the endpoint volume, so it does not count. Comments are blanked first.
4. Inline opt-out: `# security: allow-sagemaker-endpoint-unencrypted`. Rule id:
   `sagemaker-endpoint-config-no-kms/missing-kms-key`.

## When NOT to flag

- `kms_key_arn` set to a reference, variable or literal ARN at the top level.
- A different SageMaker resource (the notebook instance has its own guard).
- An audited case carrying the pragma.

## Tests

| Test | What it checks |
|---|---|
| `test_sagemaker_endpoint_config_flags_missing_kms_key` | Positive: no key fires MEDIUM (**verified_by**). |
| `test_sagemaker_endpoint_config_flags_empty_or_null_key` | `""` and `null` fire. |
| `test_sagemaker_endpoint_config_silent_when_key_set` | FP-bait: reference, variable, interpolation. |
| `test_sagemaker_endpoint_config_nested_kms_key_does_not_count` | Bypass: key only inside `data_capture_config`. |
| `test_sagemaker_endpoint_config_comment_does_not_suppress` / `_pragma_silences` | Comment and pragma handling. |
| `test_sagemaker_endpoint_config_silent_on_notebook_instance` | Other resource silent. |
| `test_sagemaker_endpoint_config_applies_gate` | `applies()` gate. |

## Known bypasses

- A resource created through a module is not seen.
- A variable that resolves to an empty string still counts as set.

## What this guard does NOT prove

It does not verify the referenced key is a customer-managed key rather than an alias of the
AWS-managed one.

# Examples

```hcl
# Flags
resource "aws_sagemaker_endpoint_configuration" "inference" {
  name = "inference"
}

# Silent
resource "aws_sagemaker_endpoint_configuration" "inference" {
  name        = "inference"
  kms_key_arn = aws_kms_key.sagemaker.arn
}
```

# Citations

[1] agentsec checklist item `7-sagemaker-endpoint-config-not-encrypted` (§7)
[2] CWE-1394
[3] OWASP:A02
[4] KICS, `assets/queries/terraform/aws/sagemaker_endpoint_configuration_encryption_disabled`,
https://github.com/Checkmarx/kics
