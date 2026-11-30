"""Guard: Terraform Azure Storage account network rules that default to Allow (checklist §6a).

    resource "azurerm_storage_account" "app" {
      name = "appstorage"
      network_rules {
        default_action = "Allow"     # the firewall is configured but lets everyone in
      }
    }

A storage account firewall (`network_rules`, or the standalone
`azurerm_storage_account_network_rules` resource) is an allowlist only when `default_action`
is `"Deny"`. With `"Allow"` the `ip_rules` / `virtual_network_subnet_ids` beside it are
decoration: any client on the internet that has (or guesses) a credential reaches the account
data plane. CWE-284 (Improper Access Control), OWASP:A05.

Mined from HashiCorp's `default-network-access-rule-set-to-deny` Sentinel policy
(`network_rules.default_action` must be `Deny`).

Fires MEDIUM on an explicit `default_action = "Allow"` inside a `network_rules` block of an
`azurerm_storage_account`, or on an `azurerm_storage_account_network_rules` resource. An
absent `network_rules` block is NOT flagged: the source policy only evaluates configured
rules, and flagging every account that never opted into the firewall would be noise.

Suppress an audited case with `# security: allow-azure-storage-network-default-allow`
anywhere in the block.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    is_nonproduct_path,
    iter_files,
    iter_terraform_resources,
    pragma_present,
    read,
    rel,
    terraform_code_view,
)

_DEFAULT_ALLOW = re.compile(r'\bdefault_action\s*=\s*"Allow"', re.IGNORECASE)
_NETWORK_RULES_OPEN = re.compile(r"\bnetwork_rules\s*\{")
_PRAGMA = re.compile(r"#\s*security:\s*allow-azure-storage-network-default-allow")

_STANDARDS = ["OWASP:A05", "CWE-284"]


def _network_rules_blocks(view: str) -> list[str]:
    """The text of each `network_rules { ... }` block in `view`, nested braces included."""
    blocks: list[str] = []
    for m in _NETWORK_RULES_OPEN.finditer(view):
        depth = 1
        i = m.end()
        while i < len(view) and depth:
            ch = view[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        blocks.append(view[m.end() : i])
    return blocks


class AzureStorageNetworkDefaultAllowGuard(Guard):
    id = "azure-storage-network-default-allow"
    title = "Azure Storage account firewall defaults to Allow"
    area = "Cloud & IaC"

    canary_plant = CanaryPlant(
        files={
            "azure_storage_network_allow.tf": (
                'resource "azurerm_storage_account" "canary" {\n'
                '  name = "canarynetstorage"\n'
                "  network_rules {\n"
                '    default_action = "Allow"\n'
                "  }\n"
                "}\n"
            ),
        },
        expects=frozenset({"azure-storage-network-default-allow/default-action-allow"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "terraform" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".tf",)):
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            out.extend(self._scan(root, f))
        return out

    def _scan(self, root: Path, f: Path) -> list[Finding]:
        out: list[Finding] = []
        for rtype, rname, start_line, body in iter_terraform_resources(read(f)):
            if rtype not in ("azurerm_storage_account", "azurerm_storage_account_network_rules"):
                continue
            body_text = "\n".join(line for _, line in body)
            if pragma_present(_PRAGMA, body_text, dialect="hcl"):
                continue
            view = terraform_code_view(body_text)
            if rtype == "azurerm_storage_account":
                hit = any(_DEFAULT_ALLOW.search(b) for b in _network_rules_blocks(view))
            else:
                hit = _DEFAULT_ALLOW.search(view) is not None
            if not hit:
                continue
            out.append(
                Finding(
                    check_id=self.id,
                    severity="medium",
                    title=self.title,
                    location=f"{rel(root, f)}:{start_line}",
                    message=(
                        f"`{rtype}.{rname}` sets the network rules `default_action = "
                        '"Allow"`, so the storage firewall admits every client that is not '
                        "explicitly denied. Any `ip_rules` or subnet allowlist beside it "
                        "has no effect."
                    ),
                    remediation=(
                        'Set `default_action = "Deny"` and list the permitted networks in '
                        "`ip_rules` / `virtual_network_subnet_ids` (keep "
                        '`bypass = ["AzureServices"]` if trusted Azure services need '
                        "access). Suppress an audited exception with "
                        "`# security: allow-azure-storage-network-default-allow` anywhere "
                        "in the block."
                    ),
                    rule="azure-storage-network-default-allow/default-action-allow",
                    standards=list(_STANDARDS),
                )
            )
        return out
