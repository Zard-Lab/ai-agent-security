"""Guard: Terraform CloudFront cache behavior that serves viewers over plain HTTP (checklist §6a).

    resource "aws_cloudfront_distribution" "site" {
      default_cache_behavior {
        viewer_protocol_policy = "allow-all"   # HTTP and HTTPS both served
        ...
      }
    }

A cache behavior with `viewer_protocol_policy = "allow-all"` answers plain-HTTP requests as well
as HTTPS ones, so session cookies, API tokens and model responses can cross the network in the
clear, and an on-path attacker can strip or rewrite them. `redirect-to-https` or `https-only`
closes it. CWE-319 (Cleartext Transmission of Sensitive Information), OWASP:A02.

Mined from the AWS Foundational Security Best Practices Sentinel set's
`cloudfront-should-require-encryption-in-transit`. The sibling `alb-listener-http-protocol`
guard covers load-balancer listeners; nothing read CloudFront.

Fires MEDIUM, once per cache behavior, on an `aws_cloudfront_distribution` whose
`default_cache_behavior` or `ordered_cache_behavior` block sets the literal
`viewer_protocol_policy = "allow-all"`. `redirect-to-https`, `https-only`, a variable, and the
text inside a comment stay silent. (An absent attribute is rejected by the provider, so it is
not flagged.)

Suppress an audited case with `# security: allow-cloudfront-allow-all` anywhere in the resource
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

_ALLOW_ALL = re.compile(r'(?m)^[ \t]*viewer_protocol_policy[ \t]*=[ \t]*"allow-all"')
_BEHAVIOR_OPEN = re.compile(r"(?m)^[ \t]*(?:default|ordered)_cache_behavior[ \t]*\{")
_PRAGMA = re.compile(r"#\s*security:\s*allow-cloudfront-allow-all")

_STANDARDS = ["OWASP:A02", "CWE-319"]


class CloudfrontViewerProtocolAllowAllGuard(Guard):
    id = "cloudfront-viewer-protocol-allow-all"
    title = "CloudFront cache behavior allows plain-HTTP viewer connections"
    area = "Cloud & IaC"

    canary_plant = CanaryPlant(
        files={
            "cloudfront_allow_all.tf": (
                'resource "aws_cloudfront_distribution" "allow_all_canary" {\n'
                "  enabled = true\n"
                "  default_cache_behavior {\n"
                '    viewer_protocol_policy = "allow-all"\n'
                '    target_origin_id       = "origin"\n'
                '    allowed_methods        = ["GET", "HEAD"]\n'
                '    cached_methods         = ["GET", "HEAD"]\n'
                "  }\n"
                "}\n"
            ),
        },
        expects=frozenset({"cloudfront-viewer-protocol-allow-all/allow-all"}),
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
            if rtype != "aws_cloudfront_distribution":
                continue
            raw = "\n".join(line for _, line in body)
            if pragma_present(_PRAGMA, raw, dialect="hcl"):
                continue
            code = terraform_code_view(raw)
            for m in _ALLOW_ALL.finditer(code):
                # Only inside a cache behavior block: the nearest preceding block opener
                # that is still open must be a (default|ordered)_cache_behavior.
                before = code[: m.start()]
                opener = list(_BEHAVIOR_OPEN.finditer(before))
                if not opener:
                    continue
                last = opener[-1]
                depth = before[last.end() :].count("{") - before[last.end() :].count("}")
                if depth != 0:
                    continue
                line = start + code.count("\n", 0, m.start())
                out.append(
                    Finding(
                        check_id=self.id,
                        severity="medium",
                        title=self.title,
                        location=f"{rel(root, f)}:{line}",
                        message=(
                            f"`aws_cloudfront_distribution.{name}` sets "
                            '`viewer_protocol_policy = "allow-all"` — viewers can connect over '
                            "plain HTTP, so cookies, tokens and responses can cross the "
                            "network unencrypted and be rewritten by an on-path attacker."
                        ),
                        remediation=(
                            'Use `viewer_protocol_policy = "redirect-to-https"` (or '
                            '`"https-only"`). Suppress an audited exception with '
                            "`# security: allow-cloudfront-allow-all` anywhere in the "
                            "resource block."
                        ),
                        rule="cloudfront-viewer-protocol-allow-all/allow-all",
                        standards=list(_STANDARDS),
                    )
                )
        return out
