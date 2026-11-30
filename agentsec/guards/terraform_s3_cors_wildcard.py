"""Guard: Terraform S3 bucket CORS rule that allows any origin to write (checklist §6a).

    resource "aws_s3_bucket_cors_configuration" "assets" {
      bucket = aws_s3_bucket.assets.id
      cors_rule {
        allowed_origins = ["*"]
        allowed_methods = ["GET", "PUT", "POST"]
      }
    }

A CORS rule with `allowed_origins = ["*"]` tells every browser that any website may call the
bucket from the user's page. With only `GET`/`HEAD` that is the normal shape of a public
static-asset bucket, so it is NOT flagged. Add `PUT`, `POST` or `DELETE` and any website a
victim visits can write to or delete from the bucket using whatever credentials the browser
holds for it (a presigned URL, a cookie-authenticated proxy), which is the high-confidence
misconfiguration. CWE-942 (Permissive Cross-domain Policy), OWASP:A05.

Mined from KICS's `s3_bucket_with_unsecured_cors_rule` query, narrowed to its high-confidence
form: it also fires on `allowed_headers = ["*"]` and on all five methods being allowed,
both of which are routine and are deliberately left alone here.

Fires MEDIUM on a `cors_rule` of an `aws_s3_bucket_cors_configuration` (or the legacy inline
`cors_rule` of an `aws_s3_bucket`) whose `allowed_origins` contains `"*"` and whose
`allowed_methods` contains `PUT`, `POST` or `DELETE`.

Suppress an audited case with `# security: allow-s3-cors-wildcard` anywhere in the resource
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
    pragma_present,
    read,
    rel,
    terraform_code_view,
)

_RESOURCES = ("aws_s3_bucket_cors_configuration", "aws_s3_bucket")
_CORS_RULE_OPEN = re.compile(r"\bcors_rule\s*\{")
_ORIGINS = re.compile(r"\ballowed_origins\s*=\s*\[(?P<v>[^\]]*)\]", re.DOTALL)
_METHODS = re.compile(r"\ballowed_methods\s*=\s*\[(?P<v>[^\]]*)\]", re.DOTALL)
_WILDCARD = re.compile(r"[\"']\*[\"']")
_WRITE_METHOD = re.compile(r"[\"'](?:PUT|POST|DELETE)[\"']", re.IGNORECASE)
_PRAGMA = re.compile(r"#\s*security:\s*allow-s3-cors-wildcard")

_STANDARDS = ["OWASP:A05", "CWE-942"]


def _cors_rule_blocks(view: str) -> list[str]:
    """The text of each `cors_rule { ... }` block in `view`, nested braces included."""
    blocks: list[str] = []
    for m in _CORS_RULE_OPEN.finditer(view):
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


class TerraformS3CorsWildcardGuard(Guard):
    id = "terraform-s3-cors-wildcard"
    title = "S3 bucket CORS rule allows any origin to write"
    area = "Cloud & IaC"

    canary_plant = CanaryPlant(
        files={
            "s3_cors_wildcard.tf": (
                'resource "aws_s3_bucket_cors_configuration" "canary" {\n'
                "  bucket = aws_s3_bucket.canary.id\n"
                "  cors_rule {\n"
                '    allowed_origins = ["*"]\n'
                '    allowed_methods = ["GET", "PUT"]\n'
                "  }\n"
                "}\n"
            ),
        },
        expects=frozenset({"terraform-s3-cors-wildcard/wildcard-origin-write"}),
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
            if not any(self._risky(rule) for rule in _cors_rule_blocks(view)):
                continue
            out.append(
                Finding(
                    check_id=self.id,
                    severity="medium",
                    title=self.title,
                    location=f"{rel(root, f)}:{start_line}",
                    message=(
                        f"`{rtype}.{rname}` has a `cors_rule` with `allowed_origins = "
                        '["*"]` and a write method (PUT/POST/DELETE). Any website a user '
                        "visits can then write objects to, or remove objects from, this bucket with whatever "
                        "credentials the browser holds for it."
                    ),
                    remediation=(
                        "List the exact origins that need access in `allowed_origins`, or "
                        "drop the write methods if the bucket only serves public reads. "
                        "Suppress an audited exception with "
                        "`# security: allow-s3-cors-wildcard` anywhere in the block."
                    ),
                    rule="terraform-s3-cors-wildcard/wildcard-origin-write",
                    standards=list(_STANDARDS),
                )
            )
        return out

    @staticmethod
    def _risky(rule: str) -> bool:
        origins = _ORIGINS.search(rule)
        methods = _METHODS.search(rule)
        return bool(
            origins
            and methods
            and _WILDCARD.search(origins.group("v"))
            and _WRITE_METHOD.search(methods.group("v"))
        )
