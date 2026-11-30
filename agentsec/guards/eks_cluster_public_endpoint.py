"""Guard: Terraform EKS cluster whose API server endpoint is public (checklist §6c).

    resource "aws_eks_cluster" "main" {
      name     = "main"
      role_arn = aws_iam_role.eks.arn
      vpc_config {
        subnet_ids = var.subnet_ids
        # endpoint_public_access defaults to true, public_access_cidrs to ["0.0.0.0/0"]
      }
    }

`vpc_config.endpoint_public_access` defaults to `true`, and with no `public_access_cidrs` the
Kubernetes API server answers the whole internet. Authentication still applies, but every
credential leak, token-replay bug or API-server CVE is then directly reachable instead of
needing a foothold inside the VPC. CWE-284, OWASP:A05.

Mined from the AWS Foundational Security Best Practices Sentinel set's
`eks-cluster-endpoints-restrict-public-access`. Existing Kubernetes guards read manifests only;
nothing covered the cluster resource itself.

Fires on an `aws_eks_cluster` whose `vpc_config` does not set `endpoint_public_access = false`:

- HIGH (`public-endpoint-open`): the public endpoint is on and `public_access_cidrs` is absent or
  contains `0.0.0.0/0`.
- MEDIUM (`public-endpoint-restricted`): the public endpoint is on but limited to a literal list
  of other CIDRs (still public, but only to those ranges).

A non-literal `endpoint_public_access` or `public_access_cidrs` (a variable) cannot be proven
either way and stays silent. Suppress an audited case with `# security: allow-eks-public-endpoint`
anywhere in the resource block.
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
    literal_bool_state,
    pragma_present,
    read,
    rel,
    terraform_code_view,
)

_VPC_CONFIG = re.compile(r"(?<![\w-])vpc_config\s*\{(?P<inner>[^{}]*)\}", re.DOTALL)
# A value opening a list runs to the closing `]` (possibly over several lines); anything else
# is the rest of the line (a variable / expression).
_PUBLIC_CIDRS = re.compile(
    r"(?m)^[ \t]*public_access_cidrs[ \t]*=\s*(?P<value>\[[^\]]*\]|\S[^\n]*)"
)
_PRAGMA = re.compile(r"#\s*security:\s*allow-eks-public-endpoint")

_STANDARDS = ["OWASP:A05", "CWE-284"]
_RULE_OPEN = "eks-cluster-public-endpoint/public-endpoint-open"
_RULE_RESTRICTED = "eks-cluster-public-endpoint/public-endpoint-restricted"


class EksClusterPublicEndpointGuard(Guard):
    id = "eks-cluster-public-endpoint"
    title = "EKS cluster API server endpoint is publicly reachable"
    area = "Cloud & IaC"

    canary_plant = CanaryPlant(
        files={
            "eks_public_endpoint.tf": (
                'resource "aws_eks_cluster" "public_endpoint_canary" {\n'
                '  name     = "public-endpoint-canary"\n'
                "  role_arn = aws_iam_role.public_endpoint_canary.arn\n"
                "  vpc_config {\n"
                "    subnet_ids = [aws_subnet.a.id, aws_subnet.b.id]\n"
                "  }\n"
                "}\n"
            ),
        },
        expects=frozenset({_RULE_OPEN}),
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
        for rtype, name, start, body in iter_terraform_resources(read(f)):
            if rtype != "aws_eks_cluster":
                continue
            body_text = "\n".join(line for _, line in body)
            if pragma_present(_PRAGMA, body_text, dialect="hcl"):
                continue
            block = _VPC_CONFIG.search(terraform_code_view(body_text))
            if block is None:
                continue  # `vpc_config` is required by the provider; nothing to read
            inner = block.group("inner")
            if literal_bool_state("endpoint_public_access", inner) in ("false", "nonliteral"):
                continue
            cidrs = _PUBLIC_CIDRS.search(inner)
            if cidrs is None:
                open_to_world = True
            else:
                value = cidrs.group("value")
                if not value.lstrip().startswith("["):
                    continue  # variable / expression: cannot be proven either way
                open_to_world = "0.0.0.0/0" in value
                # `terraform_code_view` rewrites `${...}` to `$(...)`; an interpolated entry
                # cannot prove the list restricted, but a literal world entry still fires.
                if not open_to_world and "$(" in value:
                    continue
            out.append(self._finding(root, f, start, name, open_to_world=open_to_world))
        return out

    def _finding(
        self, root: Path, f: Path, line: int, name: str, *, open_to_world: bool
    ) -> Finding:
        if open_to_world:
            message = (
                f"`aws_eks_cluster.{name}` leaves the Kubernetes API server endpoint public "
                "(`endpoint_public_access` defaults to `true`) and open to `0.0.0.0/0`. Any "
                "leaked credential, replayed token or API-server CVE is reachable straight "
                "from the internet."
            )
        else:
            message = (
                f"`aws_eks_cluster.{name}` leaves the Kubernetes API server endpoint public "
                "(`endpoint_public_access` is not `false`), limited to the listed "
                "`public_access_cidrs`. Prefer a private endpoint reached over a VPN or "
                "bastion."
            )
        return Finding(
            check_id=self.id,
            severity="high" if open_to_world else "medium",
            title=self.title,
            location=f"{rel(root, f)}:{line}",
            message=message,
            remediation=(
                "Set `endpoint_public_access = false` and `endpoint_private_access = true` in "
                "`vpc_config`, or at minimum restrict `public_access_cidrs` to your own "
                "ranges. Suppress an audited exception with "
                "`# security: allow-eks-public-endpoint` anywhere in the resource block."
            ),
            rule=_RULE_OPEN if open_to_world else _RULE_RESTRICTED,
            standards=list(_STANDARDS),
        )
