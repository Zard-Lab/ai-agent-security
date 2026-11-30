"""Guard: Terraform SageMaker notebook / model exposure defaults (checklist §7).

    resource "aws_sagemaker_notebook_instance" "dev" {
      name          = "dev"
      instance_type = "ml.t3.medium"
      role_arn      = aws_iam_role.sm.arn
      # root_access and direct_internet_access both default to "Enabled"
    }

    resource "aws_sagemaker_model" "m" {
      name               = "m"
      execution_role_arn = aws_iam_role.sm.arn
      # enable_network_isolation defaults to false
    }

Three independent rules, each gated on its own provider default:

1. **`root-access`**: `aws_sagemaker_notebook_instance.root_access` defaults to `"Enabled"`, so
   every notebook user is root on the instance and can read the instance role's credentials and
   tamper with the host. Fires when the attribute is absent or any literal other than
   `"Disabled"`. CWE-250 (Execution with Unnecessary Privileges).
2. **`direct-internet-access`**: `direct_internet_access` defaults to `"Enabled"`, giving the
   notebook a route to and from the internet outside the VPC, an exfiltration path for the
   datasets and model weights it holds. Fires when absent or any literal other than
   `"Disabled"`. CWE-284.
3. **`model-network-isolation`**: `aws_sagemaker_model.enable_network_isolation` defaults to
   `false`, so the inference container can make outbound calls. Fires when absent or a literal
   `false`. MEDIUM, and the weakest of the three: a model that downloads artifacts at start-up
   legitimately needs the network. CWE-284.

A non-literal value (a variable, a reference) cannot be proven either way and stays silent.

Mined from the AWS Foundational Security Best Practices Sentinel set's
`sagemaker-notebook-instance-root-access-check`, `sagemaker-notebook-no-direct-internet-access`
and `sagemaker-models-should-block-inbound-traffic`. OWASP:A05.

Suppress an audited case with `# security: allow-sagemaker-exposure` anywhere in the resource
block.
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
    top_level_attribute_text,
)

_PRAGMA = re.compile(r"#\s*security:\s*allow-sagemaker-exposure")

_RULE_ROOT = "sagemaker-notebook-exposure/root-access"
_RULE_INTERNET = "sagemaker-notebook-exposure/direct-internet-access"
_RULE_ISOLATION = "sagemaker-notebook-exposure/model-network-isolation"


_VALUE = r'[ \t]*=[ \t]*(?:"(?P<lit>[^"$\n]*)"|(?P<expr>[^\s"].*|"[^\n]*))$'
_ROOT_ACCESS = re.compile(r"(?m)^[ \t]*root_access" + _VALUE)
_DIRECT_INTERNET = re.compile(r"(?m)^[ \t]*direct_internet_access" + _VALUE)


def _string_attr(pattern: re.Pattern[str], attrs: str) -> str | None:
    """`"lit:<value>"` for a quoted literal, `"expr"` for any other expression, None if absent."""
    m = pattern.search(attrs)
    if m is None:
        return None
    return f"lit:{m.group('lit')}" if m.group("lit") is not None else "expr"


class SagemakerNotebookExposureGuard(Guard):
    id = "sagemaker-notebook-exposure"
    title = "SageMaker notebook root access / direct internet, or model without network isolation"
    area = "Cloud & IaC"

    canary_plant = CanaryPlant(
        files={
            "sagemaker_notebook_exposure.tf": (
                'resource "aws_sagemaker_notebook_instance" "exposure_canary" {\n'
                '  name          = "exposure-canary"\n'
                '  instance_type = "ml.t3.medium"\n'
                "  role_arn      = aws_iam_role.exposure_canary.arn\n"
                "}\n"
                "\n"
                'resource "aws_sagemaker_model" "exposure_canary" {\n'
                '  name               = "exposure-canary"\n'
                "  execution_role_arn = aws_iam_role.exposure_canary.arn\n"
                "}\n"
            ),
        },
        expects=frozenset({_RULE_ROOT, _RULE_INTERNET, _RULE_ISOLATION}),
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
            if rtype not in ("aws_sagemaker_notebook_instance", "aws_sagemaker_model"):
                continue
            body_text = "\n".join(line for _, line in body)
            if pragma_present(_PRAGMA, body_text, dialect="hcl"):
                continue
            attrs = top_level_attribute_text(terraform_code_view(body_text))
            label = f"{rtype}.{name}"
            where = f"{rel(root, f)}:{start}"
            if rtype == "aws_sagemaker_notebook_instance":
                root_access = _string_attr(_ROOT_ACCESS, attrs)
                if root_access != "expr" and root_access != "lit:Disabled":
                    out.append(self._root(label, where))
                internet = _string_attr(_DIRECT_INTERNET, attrs)
                if internet != "expr" and internet != "lit:Disabled":
                    out.append(self._internet(label, where))
            elif literal_bool_state("enable_network_isolation", attrs) in ("absent", "false"):
                out.append(self._isolation(label, where))
        return out

    def _finding(
        self, rule: str, where: str, message: str, remediation: str, standards: list[str]
    ) -> Finding:
        return Finding(
            check_id=self.id,
            severity="medium",
            title=self.title,
            location=where,
            message=message,
            remediation=remediation
            + " Suppress an audited exception with `# security: allow-sagemaker-exposure` "
            "anywhere in the resource block.",
            rule=rule,
            standards=standards,
        )

    def _root(self, label: str, where: str) -> Finding:
        return self._finding(
            _RULE_ROOT,
            where,
            f"`{label}` does not set `root_access = \"Disabled\"` (the default is "
            "`\"Enabled\"`): every notebook user is root on the instance and can read the "
            "instance role's credentials or tamper with the host.",
            'Set `root_access = "Disabled"`.',
            ["OWASP:A05", "CWE-250"],
        )

    def _internet(self, label: str, where: str) -> Finding:
        return self._finding(
            _RULE_INTERNET,
            where,
            f"`{label}` does not set `direct_internet_access = \"Disabled\"` (the default is "
            "`\"Enabled\"`): the notebook has a route to the internet outside your VPC, an "
            "exfiltration path for the datasets and model weights it holds.",
            'Set `direct_internet_access = "Disabled"` with a `subnet_id` and route egress '
            "through the VPC.",
            ["OWASP:A05", "CWE-284"],
        )

    def _isolation(self, label: str, where: str) -> Finding:
        return self._finding(
            _RULE_ISOLATION,
            where,
            f"`{label}` does not set `enable_network_isolation = true` (the default is "
            "`false`): the inference container can open outbound connections, so a "
            "compromised model artifact can exfiltrate request data.",
            "Set `enable_network_isolation = true` unless the container must fetch artifacts "
            "at start-up.",
            ["OWASP:A05", "CWE-284"],
        )
