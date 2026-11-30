---
type: Guard
title: "azure-storage-network-default-allow"
description: "Azure Storage account firewall defaults to Allow."
timestamp: "2026-11-21T10:00:00+08:00"
guard_id: "azure-storage-network-default-allow"
checklist_section: ["6a"]
standards: ["CWE-284", "OWASP:A05"]
---

# Azure Storage account firewall defaults to Allow

## The threat

A storage account firewall is an allowlist only when its `default_action` is `"Deny"`. With
`default_action = "Allow"` the `ip_rules` and `virtual_network_subnet_ids` beside it are
decoration: every client that is not explicitly denied reaches the account's data plane. The
rules look like a restriction in review while restricting nothing.

```hcl
resource "azurerm_storage_account" "app" {
  name = "appstorage"
  network_rules {
    default_action = "Allow"
  }
}
```

Mined from HashiCorp's `default-network-access-rule-set-to-deny` Sentinel policy
(`network_rules.default_action` must be `Deny`) [4].

## Detection design

1. `applies()` gate: `"terraform" in profile.features`.
2. For `azurerm_storage_account`, the `network_rules { ... }` block is extracted with brace
   matching (so a nested `private_link_access` block does not hide a later `default_action`)
   and searched for `default_action = "Allow"`. For `azurerm_storage_account_network_rules`
   the whole body is searched. Both read the comment-blanked `terraform_code_view`.
3. An absent `network_rules` block is deliberately NOT flagged: the source policy only
   evaluates configured rules, and flagging every account that never opted into the firewall
   would be noise.
4. Severity MEDIUM. Inline opt-out: `# security: allow-azure-storage-network-default-allow`.
   Rule id: `azure-storage-network-default-allow/default-action-allow`. Standards:
   `["OWASP:A05", "CWE-284"]`.

## When NOT to flag

- `default_action = "Deny"` (with or without `bypass = ["AzureServices"]`).
- No `network_rules` block at all.
- A `default_action = "Allow"` inside some other block of the storage account.
- A commented-out `# default_action = "Allow"`.

## Tests

| Test | What it checks |
|---|---|
| `test_network_default_allow_flags_inline_network_rules` | Positive: inline block fires (**verified_by**). |
| `test_network_default_allow_flags_standalone_resource` | The standalone network-rules resource fires. |
| `test_network_default_allow_flags_after_nested_block` | Bypass: nested block before `default_action`. |
| `test_network_default_allow_silent_when_deny` / `_block_absent` / `_on_unrelated_default_action` | FP-bait. |
| `test_network_default_allow_pragma_silences` / `_comment_is_not_a_finding` | Pragma and comment handling. |
| `test_network_default_allow_applies_gate` | `applies()` gate. |

## Known bypasses

- A `default_action` supplied through a variable is not evaluated.
- A storage account created in a module is not seen.

## What this guard does NOT prove

An account with no `network_rules` block is also open to all networks by default; this guard
intentionally leaves that case to avoid flagging every account.

# Examples

```hcl
# Flags: firewall configured but open
resource "azurerm_storage_account_network_rules" "app" {
  storage_account_id = azurerm_storage_account.app.id
  default_action     = "Allow"
}

# Silent: deny by default, trusted Azure services bypass
resource "azurerm_storage_account_network_rules" "app" {
  storage_account_id = azurerm_storage_account.app.id
  default_action     = "Deny"
  bypass             = ["AzureServices"]
}
```

# Citations

[1] agentsec checklist item `6a-azure-storage-network-default-allow` (§6a)
[2] CWE-284
[3] OWASP:A05
[4] HashiCorp, policy-library-azure-storage-terraform, `default-network-access-rule-set-to-deny`,
https://github.com/hashicorp/policy-library-azure-storage-terraform
