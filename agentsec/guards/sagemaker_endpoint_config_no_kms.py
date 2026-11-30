"""Guard: Terraform SageMaker endpoint configuration without a customer-managed key (checklist §7).

    resource "aws_sagemaker_endpoint_configuration" "inference" {
      name = "inference"
      production_variants {
        variant_name           = "primary"
        model_name             = aws_sagemaker_model.m.name
        instance_type          = "ml.m5.large"
        initial_instance_count = 1
      }
      # no kms_key_arn -> the endpoint's attached storage uses an AWS-managed key
    }

`kms_key_arn` on an endpoint configuration is the KMS key SageMaker uses to encrypt the
storage volume attached to the ML compute instances behind the endpoint. When it is omitted
the volume is still encrypted, with an AWS-managed key: this is NOT a missing-encryption
finding. The gap is key control, the same default-key family as
`sagemaker-notebook-not-encrypted`, `ecr-repository-not-kms-encrypted` and
`secrets-manager-default-kms`: the account has no independent control over, or audit trail
for, who can decrypt the endpoint's data. CWE-1394 (Use of Default Cryptographic Key), OWASP:A02.

Mined from KICS's `sagemaker_endpoint_configuration_encryption_disabled` query (KICS rates it
HIGH; MEDIUM here, matching the sibling notebook guard, because AWS-managed encryption is on
by default and this is the customer-managed-key upgrade).

Fires MEDIUM when an `aws_sagemaker_endpoint_configuration` block does not set `kms_key_arn`
to a real value. An empty string or `null` is the same as omitting it. The attribute is read
from the comment-blanked view, so a `# kms_key_arn = ...` comment does not count as set.

Suppress an audited case with `# security: allow-sagemaker-endpoint-unencrypted` anywhere in
the resource block.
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

_KMS_KEY_ARN = re.compile(r'\bkms_key_arn\s*=\s*(?!""|null\b)\S')
_PRAGMA = re.compile(r"#\s*security:\s*allow-sagemaker-endpoint-unencrypted")

_STANDARDS = ["OWASP:A02", "CWE-1394"]


def _top_level_kms_key_set(view: str) -> bool:
    """True when `kms_key_arn` is set at the resource's OWN top level. A `kms_key_arn` nested
    in `data_capture_config { }` encrypts captured data, not the endpoint volume, so it must
    not count. `view[0]` is the `resource ... {` opener line (depth 0 before it)."""
    depth = 0
    for line in view.splitlines():
        if depth == 1 and _KMS_KEY_ARN.search(line):
            return True
        depth += line.count("{") - line.count("}")
    return False


class SagemakerEndpointConfigNoKmsGuard(Guard):
    id = "sagemaker-endpoint-config-no-kms"
    title = "SageMaker endpoint configuration without a customer-managed encryption key"
    area = "Cloud & IaC"

    canary_plant = CanaryPlant(
        files={
            "sagemaker_endpoint_config.tf": (
                'resource "aws_sagemaker_endpoint_configuration" "canary" {\n'
                '  name = "canary-endpoint"\n'
                "  production_variants {\n"
                '    variant_name           = "primary"\n'
                '    model_name             = "canary-model"\n'
                '    instance_type          = "ml.m5.large"\n'
                "    initial_instance_count = 1\n"
                "  }\n"
                "}\n"
            ),
        },
        expects=frozenset({"sagemaker-endpoint-config-no-kms/missing-kms-key"}),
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
            if rtype != "aws_sagemaker_endpoint_configuration":
                continue
            body_text = "\n".join(line for _, line in body)
            if pragma_present(_PRAGMA, body_text, dialect="hcl"):
                continue
            if _top_level_kms_key_set(terraform_code_view(body_text)):
                continue
            out.append(
                Finding(
                    check_id=self.id,
                    severity="medium",
                    title=self.title,
                    location=f"{rel(root, f)}:{start_line}",
                    message=(
                        f"`aws_sagemaker_endpoint_configuration.{rname}` does not set "
                        "`kms_key_arn`. The storage attached to the endpoint's instances is "
                        "encrypted with an AWS-managed key, so the account has no "
                        "independent control over or audit trail for who can decrypt it."
                    ),
                    remediation=(
                        "Add `kms_key_arn = aws_kms_key.<name>.arn` referencing a "
                        "customer-managed key. Suppress an audited exception with "
                        "`# security: allow-sagemaker-endpoint-unencrypted` anywhere in the "
                        "resource block."
                    ),
                    rule="sagemaker-endpoint-config-no-kms/missing-kms-key",
                    standards=list(_STANDARDS),
                )
            )
        return out
