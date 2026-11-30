---
type: Guard
title: "azure-storage-container-public-access"
description: "Azure Storage container allows anonymous public read access."
timestamp: "2026-11-21T10:00:00+08:00"
guard_id: "azure-storage-container-public-access"
checklist_section: ["6a"]
standards: ["CWE-284", "OWASP:A05"]
---

# Azure Storage container allows anonymous public read access

## The threat

An `azurerm_storage_container` with `container_access_type = "blob"` lets anyone on the
internet read any blob in the container by URL, with no credentials. `"container"` also lets
them list every blob name. `"private"`, which is also the default when the attribute is
omitted, requires credentials. Public containers are a common source of leaked backups,
exports and logs, because the URL needs no authentication and listing exposes what is there.

This is the per-container half of `azure-storage-account-public-blob-access`: that guard checks
the account-wide guardrail, this one checks the container ACL the guardrail is meant to
override.

```hcl
resource "azurerm_storage_container" "assets" {
  name                  = "assets"
  storage_account_name  = azurerm_storage_account.app.name
  container_access_type = "blob"
}
```

Mined from HashiCorp's `blob-public-access-level-set-to-private` Sentinel policy
(`container_access_type` must be `"private"`) [4].

## Detection design

1. `applies()` gate: `"terraform" in profile.features`.
2. First pass over all `.tf` files collects the names of `azurerm_storage_account` resources
   that set `allow_nested_items_to_be_public = false` (or the older
   `allow_blob_public_access = false`).
3. Second pass isolates each `azurerm_storage_container` with `iter_terraform_resources()` and
   reads `container_access_type` from the comment-blanked `terraform_code_view`. `"blob"` or
   `"container"` fires.
4. Severity is HIGH. It drops to MEDIUM when the container's `storage_account_name` references
   one of the locked-down accounts from step 2: Azure rejects the public ACL there today, but
   it goes live as soon as the account setting is relaxed.
5. Inline opt-out: `# security: allow-azure-storage-container-public-access` in the block.
   Rule id: `azure-storage-container-public-access/public-access-type`. Standards:
   `["OWASP:A05", "CWE-284"]`.

## When NOT to flag

- `container_access_type = "private"`, or the attribute absent (default private).
- A value that is a variable or other expression (not statically known).
- A commented-out `# container_access_type = "blob"`.
- An audited static-asset container carrying the pragma.

## Tests

| Test | What it checks |
|---|---|
| `test_container_public_access_flags_blob` | Positive: `"blob"` fires HIGH (**verified_by**). |
| `test_container_public_access_flags_container` | `"container"` fires and mentions listing. |
| `test_container_public_access_silent_when_private` / `_attribute_absent` / `_on_variable` | FP-bait: private, default, variable. |
| `test_container_public_access_comment_is_not_a_finding` | Commented line is ignored. |
| `test_container_public_access_pragma_silences` | Suppress pragma. |
| `test_container_public_access_downgrades_when_account_blocks_public` and the two account tests | MEDIUM only for the referenced, locked-down account, across files. |
| `test_container_public_access_applies_gate` | `applies()` gate. |

## Known bypasses

- A container created through a module, or with a `container_access_type` taken from a
  variable, is not seen.
- A container referencing its account by a string literal rather than a resource reference is
  never downgraded (it stays HIGH, the safe direction).

## What this guard does NOT prove

It does not read live Azure state; a container flipped public in the Portal after `apply` is
invisible to a source-only check.

# Examples

```hcl
# Flags: anonymous blob read
resource "azurerm_storage_container" "assets" {
  name                  = "assets"
  storage_account_name  = azurerm_storage_account.app.name
  container_access_type = "blob"
}

# Silent: private
resource "azurerm_storage_container" "assets" {
  name                  = "assets"
  storage_account_name  = azurerm_storage_account.app.name
  container_access_type = "private"
}
```

# Citations

[1] agentsec checklist item `6a-azure-storage-container-public-access` (§6a)
[2] CWE-284
[3] OWASP:A05
[4] HashiCorp, policy-library-azure-storage-terraform, `blob-public-access-level-set-to-private`,
https://github.com/hashicorp/policy-library-azure-storage-terraform
