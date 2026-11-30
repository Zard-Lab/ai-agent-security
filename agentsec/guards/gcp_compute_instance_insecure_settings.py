"""Guard: Terraform GCP Compute Engine instance with an explicitly insecure setting (checklist §6c).

    resource "google_compute_instance" "web" {
      name           = "web"
      machine_type   = "e2-medium"
      can_ip_forward = true                       # instance can route other hosts' traffic
      metadata = {
        serial-port-enable    = "true"            # interactive serial console, no OS login
        enable-oslogin        = "false"           # falls back to long-lived metadata SSH keys
        block-project-ssh-keys = "false"          # project-wide SSH keys reach this VM
      }
    }

Four settings, each a CIS Google Cloud Foundations control, are flagged only when written
explicitly in an insecure form on a `google_compute_instance` or
`google_compute_instance_template`:

- `can_ip_forward = true`: the instance may send and receive packets whose source or
  destination is not its own address, so a compromise of it can be used to pivot or to
  intercept traffic. Legitimate for NAT/router/appliance VMs (use the pragma there).
- metadata `serial-port-enable` = true/1: an interactive serial console reachable with a
  project-level credential, bypassing the usual network and SSH controls.
- metadata `enable-oslogin` = false: opts the VM out of IAM-managed OS Login, falling back to
  unmanaged SSH keys in metadata.
- metadata `block-project-ssh-keys` = false: project-wide SSH keys are accepted by this VM.

Mined from HashiCorp's policy-library-gcp-compute-terraform (the ip-forwarding, serial-port,
OS Login and project-wide-SSH-keys policies). Those policies also flag the ABSENCE of a
setting; this guard deliberately does not: project-level metadata can set it elsewhere, so
absence is not a proven exposure. CWE-284 (Improper Access Control), OWASP:A05.

Fires MEDIUM, one finding per insecure setting. Suppress an audited case (e.g. a NAT
instance) with `# security: allow-gcp-compute-insecure-settings` anywhere in the block.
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

_RESOURCES = ("google_compute_instance", "google_compute_instance_template")
_PRAGMA = re.compile(r"#\s*security:\s*allow-gcp-compute-insecure-settings")


# A metadata map entry `key = value` (key bare or quoted; `=` or `:`; value bare or quoted). The three
# patterns are written out in full, not built from a helper, so each stays statically analysable.
_META_SERIAL = re.compile(r"""["']?serial-port-enable["']?\s*[=:]\s*["']?(?:true|1)["']?(?![\w.-])""", re.IGNORECASE)
_META_OSLOGIN = re.compile(r"""["']?enable-oslogin["']?\s*[=:]\s*["']?(?:false)["']?(?![\w.-])""", re.IGNORECASE)
_META_PROJECT_KEYS = re.compile(
    r"""["']?block-project-ssh-keys["']?\s*[=:]\s*["']?(?:false)["']?(?![\w.-])""", re.IGNORECASE
)


# (rule suffix, pattern, what it is)
_CHECKS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "ip-forwarding",
        re.compile(r"\bcan_ip_forward\s*=\s*true\b", re.IGNORECASE),
        "`can_ip_forward = true` lets the instance route packets that are not addressed to "
        "or from it, so a compromise can be used to pivot or intercept traffic",
    ),
    (
        "serial-port-enabled",
        _META_SERIAL,
        "metadata `serial-port-enable` is true, exposing an interactive serial console "
        "reachable with a project-level credential",
    ),
    (
        "oslogin-disabled",
        _META_OSLOGIN,
        "metadata `enable-oslogin` is false, so IAM-managed OS Login is off and access falls "
        "back to unmanaged SSH keys",
    ),
    (
        "project-ssh-keys-allowed",
        _META_PROJECT_KEYS,
        "metadata `block-project-ssh-keys` is false, so project-wide SSH keys are accepted "
        "by this VM",
    ),
)

_STANDARDS = ["OWASP:A05", "CWE-284"]


class GcpComputeInstanceInsecureSettingsGuard(Guard):
    id = "gcp-compute-instance-insecure-settings"
    title = "GCP Compute Engine instance with an explicitly insecure setting"
    area = "Cloud & IaC"

    canary_plant = CanaryPlant(
        files={
            "gcp_compute_insecure.tf": (
                'resource "google_compute_instance" "canary" {\n'
                '  name           = "canary-vm"\n'
                '  machine_type   = "e2-medium"\n'
                "  can_ip_forward = true\n"
                "}\n"
            ),
        },
        expects=frozenset({"gcp-compute-instance-insecure-settings/ip-forwarding"}),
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
            if rtype not in _RESOURCES:
                continue
            body_text = "\n".join(line for _, line in body)
            if pragma_present(_PRAGMA, body_text, dialect="hcl"):
                continue
            view = terraform_code_view(body_text)
            for suffix, pattern, what in _CHECKS:
                if not pattern.search(view):
                    continue
                out.append(
                    Finding(
                        check_id=self.id,
                        severity="medium",
                        title=self.title,
                        location=f"{rel(root, f)}:{start_line}",
                        message=f"`{rtype}.{rname}`: {what}.",
                        remediation=(
                            "Remove the setting or set it to its secure value "
                            "(`can_ip_forward = false`, `serial-port-enable = \"false\"`, "
                            '`enable-oslogin = "true"`, `block-project-ssh-keys = "true"`). '
                            "Suppress an audited exception (e.g. a NAT or router instance) "
                            "with `# security: allow-gcp-compute-insecure-settings` anywhere "
                            "in the block."
                        ),
                        rule=f"{self.id}/{suffix}",
                        standards=list(_STANDARDS),
                    )
                )
        return out
