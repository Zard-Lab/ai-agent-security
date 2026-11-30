"""Guard: Terraform Azure Storage container with anonymous public read access (checklist §6a).

    resource "azurerm_storage_container" "assets" {
      name                  = "assets"
      storage_account_name  = azurerm_storage_account.app.name
      container_access_type = "blob"       # or "container" -> anonymous read, no credentials
    }

`container_access_type` is the container's own ACL. `"blob"` lets anyone on the internet read
any blob in the container by URL; `"container"` additionally lets them list every blob.
`"private"` (the default when the attribute is absent) requires credentials. This is the
per-container half of the account-level `azure-storage-account-public-blob-access` guard: that
one checks the account-wide guardrail, this one checks the ACL it is meant to override.
CWE-284 (Improper Access Control), OWASP:A05.

Mined from HashiCorp's `blob-public-access-level-set-to-private` Sentinel policy
(`container_access_type` must be `"private"`).

Fires HIGH when an `azurerm_storage_container` sets `container_access_type` to `"blob"` or
`"container"`. An absent attribute is silent (the default is private). When the container's
`storage_account_name` references an `azurerm_storage_account` in the scanned tree that sets
`allow_nested_items_to_be_public = false` (or the older `allow_blob_public_access = false`),
Azure blocks the container setting, so the finding is downgraded to MEDIUM: still a wrong ACL
that goes live the moment the account guardrail is relaxed.

Suppress an audited case (e.g. a deliberately public static-asset container) with
`# security: allow-azure-storage-container-public-access` anywhere in the block.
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

_PUBLIC_ACCESS = re.compile(r'\bcontainer_access_type\s*=\s*"(blob|container)"', re.IGNORECASE)
_ACCOUNT_REF = re.compile(r"\bazurerm_storage_account\.([A-Za-z0-9_-]+)\b")
_ACCOUNT_BLOCKS_PUBLIC = re.compile(
    r"\b(?:allow_nested_items_to_be_public|allow_blob_public_access)\s*=\s*false\b"
)
_PRAGMA = re.compile(r"#\s*security:\s*allow-azure-storage-container-public-access")

_STANDARDS = ["OWASP:A05", "CWE-284"]


class AzureStorageContainerPublicAccessGuard(Guard):
    id = "azure-storage-container-public-access"
    title = "Azure Storage container allows anonymous public read access"
    area = "Cloud & IaC"

    canary_plant = CanaryPlant(
        files={
            "azure_container_public.tf": (
                'resource "azurerm_storage_container" "canary" {\n'
                '  name                  = "canary-assets"\n'
                '  storage_account_name  = "canarystorage"\n'
                '  container_access_type = "blob"\n'
                "}\n"
            ),
        },
        expects=frozenset({"azure-storage-container-public-access/public-access-type"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "terraform" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        files = [
            f
            for f in iter_files(root, (".tf",))
            if not is_nonproduct_path(rel(root, f), profile.archive_segments)
        ]
        texts = {f: read(f) for f in files}
        # Accounts that block public containers account-wide, by resource name.
        locked: set[str] = set()
        for text in texts.values():
            for rtype, rname, _line, body in iter_terraform_resources(text):
                if rtype != "azurerm_storage_account":
                    continue
                view = terraform_code_view("\n".join(line for _, line in body))
                if _ACCOUNT_BLOCKS_PUBLIC.search(view):
                    locked.add(rname)
        out: list[Finding] = []
        for f, text in texts.items():
            out.extend(self._scan(root, f, text, locked))
        return out

    def _scan(self, root: Path, f: Path, text: str, locked: set[str]) -> list[Finding]:
        out: list[Finding] = []
        for rtype, rname, start_line, body in iter_terraform_resources(text):
            if rtype != "azurerm_storage_container":
                continue
            body_text = "\n".join(line for _, line in body)
            if pragma_present(_PRAGMA, body_text, dialect="hcl"):
                continue
            view = terraform_code_view(body_text)
            m = _PUBLIC_ACCESS.search(view)
            if not m:
                continue
            ref = _ACCOUNT_REF.search(view)
            blocked = ref is not None and ref.group(1) in locked
            level = m.group(1).lower()
            out.append(
                Finding(
                    check_id=self.id,
                    severity="medium" if blocked else "high",
                    title=self.title,
                    location=f"{rel(root, f)}:{start_line}",
                    message=(
                        f"`azurerm_storage_container.{rname}` sets "
                        f'`container_access_type = "{level}"`, which allows anonymous '
                        + (
                            "read of every blob by URL and listing of the container. "
                            if level == "container"
                            else "read of any blob by URL without credentials. "
                        )
                        + (
                            "The storage account sets `allow_nested_items_to_be_public = "
                            "false`, so Azure blocks it today, but the ACL goes live the "
                            "moment that guardrail is relaxed."
                            if blocked
                            else "Anything stored in this container is exposed to the internet."
                        )
                    ),
                    remediation=(
                        'Set `container_access_type = "private"` (the default) and serve '
                        "public content through a CDN, a SAS token, or a dedicated "
                        "static-site account. Suppress an audited exception with "
                        "`# security: allow-azure-storage-container-public-access` "
                        "anywhere in the block."
                    ),
                    rule="azure-storage-container-public-access/public-access-type",
                    standards=list(_STANDARDS),
                )
            )
        return out
