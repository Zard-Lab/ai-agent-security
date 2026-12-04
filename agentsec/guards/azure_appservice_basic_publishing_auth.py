"""Guard: Azure App Service / Function App with basic-authentication publishing credentials
enabled (checklist §6c).

    resource scm 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2022-09-01' = {
      parent: site
      name: 'scm'
      properties: { allow: true }          // <- fires: Kudu / WebDeploy reachable with basic creds
    }

    resource "azurerm_linux_web_app" "api" {
      # ftp_/webdeploy_publish_basic_authentication_enabled absent -> provider default is true
    }

An App Service exposes its deployment endpoints (the SCM/Kudu site and WebDeploy, plus FTP) behind a
per-site publishing username and password when basic authentication is allowed. That is a static,
single-factor, long-lived credential reachable from the internet, instead of an Entra ID identity
with its own policies, MFA and short-lived tokens. Azure's own documentation notes that FTP basic
authentication also depends on SCM basic authentication being allowed. CWE-308 (Use of
Single-factor Authentication) for an explicit enablement, CWE-1188 (Insecure Default
Initialization of Resource) for the provider-default case, OWASP:A07.

Three IaC surfaces, one guard (a sibling of the `arm-appservice-https-only-disabled` family):

- ARM JSON and Bicep: the child resource type
  `Microsoft.Web/sites/basicPublishingCredentialsPolicies`, name `ftp` or `scm`, with
  `properties.allow` set to the literal `true`. Inline-nested children (ARM) and the
  `existing`-less Bicep `resource <symbol> '<type>@<api>' = { ... }` shape are both read, so an
  aliased resource symbol fires like any other. An ABSENT child resource stays SILENT: the platform
  default for a site with no such resource is not documented consistently, so this guard will not
  assert one.
- Terraform `azurerm_linux_web_app`, `azurerm_windows_web_app`, `azurerm_linux_function_app` and
  `azurerm_windows_function_app`: the arguments `ftp_publish_basic_authentication_enabled` and
  `webdeploy_publish_basic_authentication_enabled` both default to `true` in the provider
  documentation of those four resources. (The older `azurerm_app_service` family does not carry
  the argument, so it is not scanned.)
- Terraform `azapi_resource` declaring the same child type with `allow = true` in its body.

Rules:

- `explicit-enabled` (MEDIUM): a literal `true` on one of the arguments / `allow` properties.
- `default-enabled` (LOW, a review signal): the Terraform argument is absent, so the provider
  default (`true`) applies, or it reads a same-file `variable`/`locals` value whose literal
  default is `true`. The message states which, and that a `.tfvars` or `-var` value may override
  a variable default.

Silent on purpose: `allow: false`, `= false`, a value that cannot be resolved (a parameter, a
variable with no literal default, an expression), commented-out lines, a resource of another type
(slots, container apps, the older `azurerm_app_service`), and dev/test/example paths.

Suppress an audited Terraform case with `# security: allow-azure-basic-publishing-auth` anywhere in
the resource block. ARM JSON has no comment syntax and Bicep has no comment dialect in
`guards/base.py`, so those two surfaces take no pragma: set `allow: false`, or baseline the finding.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.arm import arm_resources
from agentsec.bicep import bicep_resources
from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    is_nonproduct_path,
    iter_files,
    iter_terraform_locals_blocks,
    iter_terraform_resources,
    iter_terraform_variable_blocks,
    literal_bool_state,
    pragma_present,
    read,
    rel,
    terraform_code_view,
    top_level_attribute_text,
)

_PRAGMA = re.compile(r"#\s*security:\s*allow-azure-basic-publishing-auth")

_POLICY_TYPE = "Microsoft.Web/sites/basicPublishingCredentialsPolicies"
_TF_APP_TYPES = frozenset({
    "azurerm_linux_web_app",
    "azurerm_windows_web_app",
    "azurerm_linux_function_app",
    "azurerm_windows_function_app",
})
_TF_ATTRS = (
    "ftp_publish_basic_authentication_enabled",
    "webdeploy_publish_basic_authentication_enabled",
)

_ARM_ALLOW_TRUE = re.compile(r'"allow"\s*:\s*true\b')
# Bicep: a `//` comment is blanked, string literals are kept (`'//'` inside a string is not one).
_BICEP_NOISE = re.compile(r"('(?:\\.|[^'\\\n])*')|//[^\n]*")
_BICEP_ALLOW_TRUE = re.compile(r"(?<![\w.'])allow[^\S\n]*:[^\S\n]*true\b")
_AZAPI_TYPE = re.compile(r'(?m)^[^\S\n]*type[^\S\n]*=[^\S\n]*"Microsoft\.Web/sites/basicPublishingCredentialsPolicies\b')
_AZAPI_ALLOW_TRUE = re.compile(r'(?<![\w.])["\']?allow["\']?[^\S\n]*[=:][^\S\n]*true\b')
_REF = re.compile(r"^[^\S\n]*(?:var|local)\.(\w+)[^\S\n]*$")

_STANDARDS_EXPLICIT = ["OWASP:A07", "CWE-308"]
_STANDARDS_DEFAULT = ["OWASP:A07", "CWE-1188"]

_RULE_EXPLICIT = "azure-appservice-basic-publishing-auth/explicit-enabled"
_RULE_DEFAULT = "azure-appservice-basic-publishing-auth/default-enabled"


_ATTR_ASSIGNMENT = re.compile(
    r"(?m)^[^\S\n]*(ftp_publish_basic_authentication_enabled"
    r"|webdeploy_publish_basic_authentication_enabled)[^\S\n]*=([^\n]*)$"
)


def _tf_scalars(text: str) -> tuple[dict[str, str], dict[str, str]]:
    """Same-file `variable` defaults and `locals` entries whose value is a bare `true`/`false`."""
    variables: dict[str, str] = {}
    for name, _start, body in iter_terraform_variable_blocks(text):
        view = top_level_attribute_text(terraform_code_view("\n".join(ln for _, ln in body)))
        state = literal_bool_state("default", view)
        if state in ("true", "false"):
            variables[name] = state
    local_values: dict[str, str] = {}
    for _start, body in iter_terraform_locals_blocks(text):
        view = top_level_attribute_text(terraform_code_view("\n".join(ln for _, ln in body)))
        for m in re.finditer(r"(?m)^[^\S\n]*(\w+)[^\S\n]*=[^\S\n]*(true|false)[^\S\n]*$", view):
            local_values[m.group(1)] = m.group(2)
    return variables, local_values


class AzureAppserviceBasicPublishingAuthGuard(Guard):
    id = "azure-appservice-basic-publishing-auth"
    title = "Azure App Service basic-authentication publishing credentials enabled"
    area = "Cloud & IaC"
    surfacing_rule_prefixes = (_RULE_DEFAULT,)

    # azure_basic_publishing.tf: a Linux web app that sets webdeploy basic auth to a literal true
    # -> fires azure-appservice-basic-publishing-auth/explicit-enabled. Must NOT contain the
    # allow-azure-basic-publishing-auth pragma.
    canary_plant = CanaryPlant(
        files={
            "azure_basic_publishing.tf": (
                'resource "azurerm_linux_web_app" "canary" {\n'
                '  name                = "canary-app"\n'
                '  resource_group_name = "canary-rg"\n'
                '  location            = "westeurope"\n'
                '  service_plan_id     = "canary-plan"\n'
                "  webdeploy_publish_basic_authentication_enabled = true\n"
                "  site_config {}\n"
                "}\n"
            ),
        },
        expects=frozenset({_RULE_EXPLICIT}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return bool({"terraform", "arm", "bicep"} & profile.features)

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".tf",)):
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            out.extend(self._scan_terraform(root, f))
        for f in iter_files(root, (".bicep",)):
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            out.extend(self._scan_bicep(root, f))
        for f in iter_files(root, (".json",)):
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            out.extend(self._scan_arm(root, f))
        return out

    # --- ARM JSON -----------------------------------------------------------------------------

    def _scan_arm(self, root: Path, f: Path) -> list[Finding]:
        text = read(f)
        if "basicPublishingCredentialsPolicies" not in text:
            return []
        out: list[Finding] = []
        for resource in arm_resources(text):
            if resource.resource_type != _POLICY_TYPE:
                continue
            if _ARM_ALLOW_TRUE.search(resource.block):
                out.append(self._explicit(rel(root, f), resource.name or _POLICY_TYPE, "ARM template"))
        return out

    # --- Bicep --------------------------------------------------------------------------------

    def _scan_bicep(self, root: Path, f: Path) -> list[Finding]:
        text = read(f)
        if "basicPublishingCredentialsPolicies" not in text:
            return []
        out: list[Finding] = []
        for resource in bicep_resources(text):
            if resource.resource_type != _POLICY_TYPE:
                continue
            code = _BICEP_NOISE.sub(lambda m: m.group(1) or "", resource.block)
            if _BICEP_ALLOW_TRUE.search(code):
                out.append(
                    self._explicit(f"{rel(root, f)}:{resource.start_line}", resource.name, "Bicep resource")
                )
        return out

    # --- Terraform ----------------------------------------------------------------------------

    def _scan_terraform(self, root: Path, f: Path) -> list[Finding]:
        text = read(f)
        if "azurerm_" not in text and "azapi_resource" not in text:
            return []
        out: list[Finding] = []
        variables: dict[str, str] | None = None
        local_values: dict[str, str] = {}
        for rtype, name, start, body in iter_terraform_resources(text):
            if rtype not in _TF_APP_TYPES and rtype != "azapi_resource":
                continue
            body_text = "\n".join(line for _, line in body)
            if pragma_present(_PRAGMA, body_text, dialect="hcl"):
                continue
            view = terraform_code_view(body_text)
            where = f"{rel(root, f)}:{start}"
            if rtype == "azapi_resource":
                if _AZAPI_TYPE.search(view) and _AZAPI_ALLOW_TRUE.search(view):
                    out.append(self._explicit(where, f"azapi_resource.{name}", "azapi resource"))
                continue
            top = top_level_attribute_text(view)
            explicit: list[str] = []
            defaulted: list[str] = []
            via_ref: list[str] = []
            assigned = {a.group(1): a for a in _ATTR_ASSIGNMENT.finditer(top)}
            for attr in _TF_ATTRS:
                state = literal_bool_state(attr, top)
                m = assigned.get(attr)
                if m is not None and state == "absent":
                    continue  # set to something this guard cannot read (`!var.x`, a call): silent
                if state == "true":
                    explicit.append(attr)
                elif state == "absent":
                    defaulted.append(attr)
                elif state == "nonliteral":
                    ref = _REF.match(m.group(2)) if m else None
                    if ref is None:
                        continue  # an expression that cannot be resolved: not asserted either way
                    if variables is None:
                        variables, local_values = _tf_scalars(text)
                    key = ref.group(1)
                    value = (variables if m is not None and "var." in m.group(2) else local_values).get(key)
                    if value == "true":
                        via_ref.append(attr)
            if explicit:
                out.append(self._explicit(where, f"{rtype}.{name}", "Terraform resource", attrs=explicit))
            elif defaulted or via_ref:
                out.append(self._default(where, f"{rtype}.{name}", defaulted, via_ref))
        return out

    # --- findings -----------------------------------------------------------------------------

    def _explicit(
        self, location: str, label: str, kind: str, attrs: list[str] | None = None
    ) -> Finding:
        what = ", ".join(f"`{a} = true`" for a in attrs) if attrs else "`allow` set to `true`"
        return Finding(
            check_id=self.id,
            severity="medium",
            title=self.title,
            location=location,
            message=(
                f"{kind} `{label}` enables basic-authentication publishing ({what}). The site's SCM "
                "(Kudu) and WebDeploy endpoints, and FTP, then accept a static publishing "
                "username and password, a single-factor credential, instead of an Entra ID "
                "identity. FTP basic authentication additionally requires SCM basic "
                "authentication to be allowed."
            ),
            remediation=(
                "Set `allow: false` on the `ftp` and `scm` basicPublishingCredentialsPolicies "
                "(Terraform: `ftp_publish_basic_authentication_enabled = false` and "
                "`webdeploy_publish_basic_authentication_enabled = false`) and deploy with an "
                "Entra ID identity (a GitHub OIDC federated credential or a service principal). "
                "Suppress an audited Terraform exception with "
                "`# security: allow-azure-basic-publishing-auth` anywhere in the resource block."
            ),
            rule=_RULE_EXPLICIT,
            standards=list(_STANDARDS_EXPLICIT),
        )

    def _default(self, location: str, label: str, defaulted: list[str], via_ref: list[str]) -> Finding:
        parts: list[str] = []
        if defaulted:
            parts.append(
                f"{', '.join(f'`{a}`' for a in defaulted)} "
                f"{'is' if len(defaulted) == 1 else 'are'} not set, and the azurerm provider "
                "documents a default of `true`"
            )
        if via_ref:
            parts.append(
                f"{', '.join(f'`{a}`' for a in via_ref)} reads a same-file variable or local whose "
                "literal value is `true` (a `.tfvars` file or `-var` flag may override it)"
            )
        return Finding(
            check_id=self.id,
            severity="low",
            title=self.title,
            location=location,
            message=(
                f"Terraform resource `{label}` leaves basic-authentication publishing on by "
                f"default: {'; '.join(parts)}. The SCM (Kudu), WebDeploy and FTP endpoints then "
                "accept a static publishing username and password. This is a review signal about "
                "the provider default, not a proven exposure."
            ),
            remediation=(
                "Set `ftp_publish_basic_authentication_enabled = false` and "
                "`webdeploy_publish_basic_authentication_enabled = false` explicitly, and deploy "
                "with an Entra ID identity. Suppress an audited exception with "
                "`# security: allow-azure-basic-publishing-auth` anywhere in the resource block."
            ),
            rule=_RULE_DEFAULT,
            standards=list(_STANDARDS_DEFAULT),
        )
