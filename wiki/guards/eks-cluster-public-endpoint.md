---
type: Guard
title: "eks-cluster-public-endpoint"
description: "EKS cluster API server endpoint is publicly reachable."
timestamp: "2026-11-21T12:00:00+08:00"
guard_id: "eks-cluster-public-endpoint"
checklist_section: ["6c"]
standards: ["CWE-284", "OWASP:A05"]
---

# EKS cluster API server endpoint is publicly reachable

## The threat

`vpc_config.endpoint_public_access` defaults to `true` and `public_access_cidrs` to `0.0.0.0/0`, so the Kubernetes API server answers the whole internet. Any leaked credential, replayed token or API-server CVE is then reachable without a foothold in the VPC. CWE-284, OWASP:A05.

Mined from the AWS Foundational Security Best Practices Sentinel policy set (`eks-cluster-endpoints-restrict-public-access`).

## Why this guard fits the stack

The bad pattern in a FastAPI + LLM/RAG deployment:

```hcl
resource "aws_eks_cluster" "main" {
  name     = "main"
  role_arn = aws_iam_role.eks.arn
  vpc_config {
    subnet_ids = var.subnet_ids
  }
}
```

## Detection design

1. `applies()` gate: `"terraform" in profile.features`; scans `.tf` files, skipping non-product paths.
2. `iter_terraform_resources()` isolates each `aws_eks_cluster`; the `vpc_config { ... }` block is read from `terraform_code_view()` so an interpolated subnet id cannot cut the block short.
3. Silent when `endpoint_public_access = false` (or a non-literal). Otherwise fires.
4. Rule `public-endpoint-open` (HIGH): `public_access_cidrs` absent or containing `0.0.0.0/0` (the list may span several lines).
5. Rule `public-endpoint-restricted` (MEDIUM): public but limited to a literal list of other CIDRs; a non-literal `public_access_cidrs` is silent.
6. Pragma: `# security: allow-eks-public-endpoint` anywhere in the resource block.

## When NOT to flag

- `endpoint_public_access = false` with `endpoint_private_access = true`.
- A deliberately public dev cluster, suppressed with the pragma.

## Tests

`test_eks_*` in `tests/guards/test_eks_cluster_public_endpoint.py`: default fires open, explicit true / world CIDRs fire open, restricted CIDRs fire medium, mixed list fires open, private silent, variables silent, commented private flag does not suppress, interpolated subnets do not hide the flag, pragma, unrelated resource, `applies()` gate.

## Known bypasses

- Cluster created by a community module (`terraform-aws-modules/eks`): only literal `aws_eks_cluster` resources are read.
- `public_access_cidrs = var.cidrs` that resolves to `0.0.0.0/0`.

## What this guard does NOT prove

A silent guard does not confirm the applied infrastructure matches the source (drift), or that a
resource provisioned outside Terraform is configured safely. This is a source-only check.

# Examples

```hcl
# Flags
resource "aws_eks_cluster" "main" {
  role_arn = aws_iam_role.eks.arn
  vpc_config {
    subnet_ids = var.subnet_ids
  }
}

# Silent
resource "aws_eks_cluster" "main" {
  role_arn = aws_iam_role.eks.arn
  vpc_config {
    subnet_ids              = var.subnet_ids
    endpoint_public_access  = false
    endpoint_private_access = true
  }
}
```

# Citations

[1] agentsec checklist item `6c-eks-cluster-public-endpoint` (§6c)
[2] CWE-284
[3] OWASP:A05
