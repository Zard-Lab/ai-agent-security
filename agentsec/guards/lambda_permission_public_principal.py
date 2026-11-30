"""Guard: Terraform Lambda permission that lets any AWS principal invoke the function (§6a).

    resource "aws_lambda_permission" "open" {
      statement_id  = "AllowAnyone"
      action        = "lambda:InvokeFunction"
      function_name = aws_lambda_function.tool.function_name
      principal     = "*"             # any AWS account can invoke this function
    }

An `aws_lambda_permission` with `principal = "*"` adds a resource-policy statement that grants
the action to every AWS principal. With `action = "lambda:InvokeFunction"` that is a function
anyone with an AWS account (or, for a function URL with `function_url_auth_type = "NONE"`,
anyone at all) can run with the function's execution role: an agent tool-runner Lambda becomes a
public code-execution endpoint. CWE-284 (Improper Access Control), OWASP:A01.

Mined from the AWS Foundational Security Best Practices Sentinel set's
`lambda-function-public-access-prohibited`, with one refinement: the source flags every wildcard
principal, this guard stays silent when the permission also sets `source_arn`, `source_account`
or `principal_org_id`, which is how a wildcard principal is legitimately narrowed (the AWS docs
use it for service triggers that need an account scope).

Fires HIGH on an `aws_lambda_permission` resource whose own `principal` attribute is the literal
`"*"` and which sets none of the three narrowing attributes. A variable principal cannot be
proven public and is skipped.

Suppress an audited case (a deliberately public function URL) with
`# security: allow-lambda-public-principal` anywhere in the resource block.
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
    top_level_attribute_text,
)

_PRINCIPAL_WILDCARD = re.compile(r'(?m)^[ \t]*principal[ \t]*=[ \t]*"\*"[ \t]*$')
_NARROWING = re.compile(r"(?m)^[ \t]*(?:source_arn|source_account|principal_org_id)[ \t]*=")
_PRAGMA = re.compile(r"#\s*security:\s*allow-lambda-public-principal")

_STANDARDS = ["OWASP:A01", "CWE-284"]


class LambdaPermissionPublicPrincipalGuard(Guard):
    id = "lambda-permission-public-principal"
    title = "Lambda permission grants invocation to any AWS principal"
    area = "Cloud & IaC"

    canary_plant = CanaryPlant(
        files={
            "lambda_permission_public.tf": (
                'resource "aws_lambda_permission" "public_canary" {\n'
                '  statement_id  = "AllowAnyone"\n'
                '  action        = "lambda:InvokeFunction"\n'
                "  function_name = aws_lambda_function.public_canary.function_name\n"
                '  principal     = "*"\n'
                "}\n"
            ),
        },
        expects=frozenset({"lambda-permission-public-principal/wildcard-principal"}),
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
            if rtype != "aws_lambda_permission":
                continue
            body_text = "\n".join(line for _, line in body)
            if pragma_present(_PRAGMA, body_text, dialect="hcl"):
                continue
            attrs = top_level_attribute_text(terraform_code_view(body_text))
            principal = _PRINCIPAL_WILDCARD.search(attrs)
            if principal is None or _NARROWING.search(attrs):
                continue
            line = start
            out.append(
                Finding(
                    check_id=self.id,
                    severity="high",
                    title=self.title,
                    location=f"{rel(root, f)}:{line}",
                    message=(
                        f"`aws_lambda_permission.{name}` sets `principal = \"*\"` with no "
                        "`source_arn`, `source_account` or `principal_org_id` — every AWS "
                        "principal can invoke the function with its execution role, so a "
                        "tool-runner function becomes a public execution endpoint."
                    ),
                    remediation=(
                        "Name the calling service or account in `principal` and add "
                        "`source_arn` (or `source_account` / `principal_org_id`) to scope it. "
                        "Suppress an audited public function URL with "
                        "`# security: allow-lambda-public-principal` anywhere in the resource "
                        "block."
                    ),
                    rule="lambda-permission-public-principal/wildcard-principal",
                    standards=list(_STANDARDS),
                )
            )
        return out
