"""Guard: Terraform EC2 instance / launch template that does not require IMDSv2 (checklist §6c).

    resource "aws_instance" "app" {
      ami           = data.aws_ami.al2023.id
      instance_type = "t3.medium"
      metadata_options {
        http_tokens = "optional"      # IMDSv1 stays enabled
      }
    }

The instance metadata service hands out the instance role's temporary credentials to anything
that can reach `http://169.254.169.254`. IMDSv1 answers a plain GET, so a single SSRF bug in an
app or an LLM agent's fetch tool is enough to read those credentials. IMDSv2 requires a
session token fetched with a PUT, which a plain SSRF cannot do. Setting
`metadata_options { http_tokens = "required" }` turns IMDSv1 off. CWE-918 (SSRF), OWASP:A05.

Mined from the AWS Foundational Security Best Practices Sentinel set's
`ec2-metadata-imdsv2-required` and `ec2-launch-template-imdsv2-check`.

Fires on an `aws_instance` or `aws_launch_template`:

- HIGH (`tokens-optional`): `metadata_options { http_tokens = "optional" }` is written out.
- MEDIUM (`metadata-options-missing`): no `metadata_options` block at all. The launch template
  default is `optional`; an instance inherits an AMI / account default that a repo cannot see.

Silent when `http_tokens = "required"`, when `http_endpoint = "disabled"` (no metadata service),
when the value is not a literal (a variable cannot be proven either way), when a
`dynamic "metadata_options"` block builds it, when an `aws_instance` takes its settings from a
`launch_template { }` block, and for the whole repo when an `aws_ec2_instance_metadata_defaults`
resource sets `http_tokens = "required"` (the account-level default the source also honours).

Suppress an audited case with `# security: allow-ec2-imdsv1` anywhere in the resource block.
"""
from __future__ import annotations

import re
from pathlib import Path

# security: allow-metadata-endpoint (this guard's docs and messages name the IMDS address on purpose)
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

_RESOURCE_TYPES = frozenset({"aws_instance", "aws_launch_template"})
_METADATA_OPTIONS = re.compile(r"(?<![\w-])metadata_options\s*\{(?P<inner>[^{}]*)\}", re.DOTALL)
_DYNAMIC_METADATA_OPTIONS = re.compile(r'\bdynamic\s+"metadata_options"')
_LAUNCH_TEMPLATE_BLOCK = re.compile(r"(?m)^[ \t]*launch_template[ \t]*\{")
_HTTP_TOKENS = re.compile(r'(?m)^[ \t]*http_tokens[ \t]*=[ \t]*(?:"(?P<lit>[^"]*)"|(?P<expr>\S+))')
_HTTP_ENDPOINT_DISABLED = re.compile(r'(?m)^[ \t]*http_endpoint[ \t]*=[ \t]*"disabled"')
_PRAGMA = re.compile(r"#\s*security:\s*allow-ec2-imdsv1")

_STANDARDS = ["OWASP:A05", "CWE-918"]
_RULE_OPTIONAL = "ec2-imdsv2-not-required/tokens-optional"
_RULE_MISSING = "ec2-imdsv2-not-required/metadata-options-missing"


def _account_default_requires_imdsv2(files: list[Path]) -> bool:
    """True when any `aws_ec2_instance_metadata_defaults` resource sets `http_tokens = "required"`."""
    for f in files:
        for rtype, _name, _start, body in iter_terraform_resources(read(f)):
            if rtype != "aws_ec2_instance_metadata_defaults":
                continue
            code = terraform_code_view("\n".join(line for _, line in body))
            m = _HTTP_TOKENS.search(code)
            if m is not None and m.group("lit") == "required":
                return True
    return False


class Ec2Imdsv2NotRequiredGuard(Guard):
    id = "ec2-imdsv2-not-required"
    title = "EC2 instance / launch template does not require IMDSv2"
    area = "Cloud & IaC"

    # imdsv2_optional.tf: aws_instance with http_tokens = "optional" -> fires tokens-optional;
    # aws_launch_template with no metadata_options -> fires metadata-options-missing.
    canary_plant = CanaryPlant(
        files={
            "imdsv2_optional.tf": (
                'resource "aws_instance" "imds_canary" {\n'
                '  ami           = "ami-0abcdef1234567890"\n'
                '  instance_type = "t3.micro"\n'
                "  metadata_options {\n"
                '    http_tokens = "optional"\n'
                "  }\n"
                "}\n"
                "\n"
                'resource "aws_launch_template" "imds_canary" {\n'
                '  name_prefix   = "imds-canary"\n'
                '  instance_type = "t3.micro"\n'
                "}\n"
            ),
        },
        expects=frozenset({_RULE_OPTIONAL, _RULE_MISSING}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "terraform" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        files = [
            f
            for f in iter_files(root, (".tf",))
            if not is_nonproduct_path(rel(root, f), profile.archive_segments)
        ]
        if _account_default_requires_imdsv2(files):
            return []
        out: list[Finding] = []
        for f in files:
            out.extend(self._scan(root, f))
        return out

    def _scan(self, root: Path, f: Path) -> list[Finding]:
        out: list[Finding] = []
        for rtype, name, start, body in iter_terraform_resources(read(f)):
            if rtype not in _RESOURCE_TYPES:
                continue
            body_text = "\n".join(line for _, line in body)
            if pragma_present(_PRAGMA, body_text, dialect="hcl"):
                continue
            code = terraform_code_view(body_text)
            if _DYNAMIC_METADATA_OPTIONS.search(code):
                continue
            if rtype == "aws_instance" and _LAUNCH_TEMPLATE_BLOCK.search(code):
                continue  # settings come from the referenced launch template
            label = f"{rtype}.{name}"
            block = _METADATA_OPTIONS.search(code)
            if block is None:
                out.append(self._finding(root, f, start, label, missing=True))
                continue
            inner = block.group("inner")
            if _HTTP_ENDPOINT_DISABLED.search(inner):
                continue
            tokens = _HTTP_TOKENS.search(inner)
            if tokens is None:
                # block present, http_tokens unset: provider default is "optional"
                out.append(self._finding(root, f, start, label, missing=False))
            elif tokens.group("lit") == "optional":
                line = start + code.count("\n", 0, block.start("inner") + tokens.start())
                out.append(self._finding(root, f, line, label, missing=False))
        return out

    def _finding(self, root: Path, f: Path, line: int, label: str, *, missing: bool) -> Finding:
        if missing:
            message = (
                f"`{label}` has no `metadata_options` block, so IMDSv2 is not enforced "
                "(a launch template defaults to `http_tokens = \"optional\"`; an instance "
                "inherits whatever the AMI or account defaults to). A single SSRF bug can then "
                "read the instance role's credentials from 169.254.169.254."
            )
        else:
            message = (
                f"`{label}` leaves IMDSv1 enabled (`http_tokens` is `optional`). A single SSRF "
                "bug in the app, or an agent's URL-fetch tool, can read the instance role's "
                "temporary credentials with a plain GET to 169.254.169.254."
            )
        return Finding(
            check_id=self.id,
            severity="medium" if missing else "high",
            title=self.title,
            location=f"{rel(root, f)}:{line}",
            message=message,
            remediation=(
                'Add `metadata_options { http_tokens = "required" }` (and keep '
                "`http_put_response_hop_limit = 1` unless containers need 2), or set the "
                'account default with `aws_ec2_instance_metadata_defaults { http_tokens = '
                '"required" }`. Suppress an audited exception with '
                "`# security: allow-ec2-imdsv1` anywhere in the resource block."
            ),
            rule=_RULE_MISSING if missing else _RULE_OPTIONAL,
            standards=list(_STANDARDS),
        )
