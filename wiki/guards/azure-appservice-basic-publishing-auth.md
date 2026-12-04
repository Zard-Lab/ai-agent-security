---
type: Guard
title: "azure-appservice-basic-publishing-auth"
description: "Azure App Service / Function App has basic-authentication publishing credentials (FTP, SCM/Kudu, WebDeploy) enabled."
timestamp: "2026-12-03T00:00:00Z"
guard_id: "azure-appservice-basic-publishing-auth"
checklist_section: ["2b"]
standards: ["OWASP:A07", "CWE-308", "CWE-1188"]
---

# Azure App Service basic-authentication publishing credentials enabled

_Author - 2026-12-03_

---

## The threat

An App Service exposes its deployment endpoints (the SCM/Kudu site, WebDeploy and FTP) behind a
per-site publishing username and password when basic authentication is allowed. That is a static,
single-factor, long-lived credential reachable from the internet, in place of an Entra ID identity
with MFA, conditional access and short-lived tokens. Azure's documentation also states that FTP basic
authentication depends on SCM basic authentication being allowed, so enabling SCM is the root switch.
CWE-308 (Use of Single-factor Authentication) for an explicit enablement, CWE-1188 (Insecure Default
Initialization of Resource) for the provider-default case, OWASP:A07.

## Verified facts this guard is built on

- ARM, Bicep and azapi: the child resource type
  `Microsoft.Web/sites/basicPublishingCredentialsPolicies`, name `ftp` or `scm`, with
  `properties.allow` (a boolean). Source: Azure App Service documentation, "Disable basic
  authentication in App Service deployments". The platform default when the child resource is absent
  is not documented consistently, so an absent resource is deliberately silent.
- Terraform `azurerm_linux_web_app`, `azurerm_windows_web_app`, `azurerm_linux_function_app` and
  `azurerm_windows_function_app`: the arguments `ftp_publish_basic_authentication_enabled` and
  `webdeploy_publish_basic_authentication_enabled` are optional and default to `true`. Source: the
  azurerm provider documentation for each of those four resources (re-read for this guard; the older
  `azurerm_app_service` resource has no such argument and is not scanned).

## Detection design

1. `applies()`: any of `terraform`, `arm`, `bicep` in `profile.features`.
2. ARM JSON (`arm_resources`, which also resolves inline-nested children): the exact type
   `Microsoft.Web/sites/basicPublishingCredentialsPolicies` with `"allow": true`.
3. Bicep (`bicep_resources`): the same type under any resource symbol, `allow: true` read from the
   resource body with `//` comments blanked.
4. Terraform: the four resource types above read through the comment-blanked, top-level-only view of
   the body; plus `azapi_resource` whose `type` is the policies type and whose body sets `allow = true`.
5. Rules and severity: `explicit-enabled` (MEDIUM) for a literal `true`; `default-enabled` (LOW, a
   review signal) when a Terraform argument is absent (provider default `true`) or reads a same-file
   `variable` default or `locals` entry that is literally `true`. One finding per resource, the
   explicit rule winning.
6. Pragma: `# security: allow-azure-basic-publishing-auth` anywhere in a Terraform resource block.
   ARM JSON has no comments and Bicep has no comment dialect in the shared helpers, so those two take
   no pragma.

## When NOT to flag

`allow: false` / `= false`; an absent ARM or Bicep child resource; a parameter, expression or a
variable with no literal default (cannot be resolved); a commented line; an attribute inside a nested
block; resources of other types (`azurerm_app_service`, slots, storage); test, example and fixture
paths.

## Tests

`tests/guards/test_azure_appservice_basic_publishing_auth.py` covers each surface in both directions:
ARM (explicit, nested child, false, absent, expression, other type, test path), Bicep (aliased symbol,
one-line properties, false, comments, parameter reference, other type), Terraform (each of the four
resource types, quoted true, absent, partially set, both false, variable and locals resolution,
unresolved, comments, nested block, other types, pragma as comment versus string, test path) and azapi.

## Known bypasses

- A `.tfvars` or `-var` value overriding a variable default the guard resolved (the finding says so)
  or flipping one it read as `false`.
- A Bicep or ARM `allow` set from a parameter, whatever its default.
- Terraform modules: the argument set inside a called module is not followed.
- Function-app slots and `azurerm_*_slot` resources are not scanned (not verified to carry the argument).

## What this guard does NOT prove

A silent guard proves only that the scanned files do not set the literal. The effective state in the
subscription (portal toggles, policy-enforced settings, drift) is out of scope.

## Checklist mapping

`2b-azure-appservice-basic-publishing-auth` (section 2b, partial).

## Standards

- OWASP:A07 (Identification and Authentication Failures)
- CWE-308 (Use of Single-factor Authentication)
- CWE-1188 (Insecure Default Initialization of Resource)

## Related guards

- `arm-appservice-https-only-disabled`: sibling `Microsoft.Web/sites` guard for transport security.
- `azure-storage-account-https-only`: same Terraform resource-block and pragma shape.

# Citations

[1] agentsec checklist item `2b-azure-appservice-basic-publishing-auth` (section 2b)
[2] Azure App Service documentation, "Disable basic authentication in App Service deployments"
[3] Terraform azurerm provider documentation for the four web/function app resources
[4] OWASP:A07, CWE-308, CWE-1188
