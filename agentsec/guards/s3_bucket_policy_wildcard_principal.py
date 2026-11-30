"""Guard: Terraform resource policy grants an action to any AWS principal (checklist §6a).

    resource "aws_s3_bucket_policy" "app" {
      bucket = aws_s3_bucket.app.id
      policy = jsonencode({
        Statement = [{
          Effect    = "Allow"
          Principal = "*"          # any AWS account, or anyone if the bucket is also public
          Action    = "s3:GetObject"
          Resource  = "${aws_s3_bucket.app.arn}/*"
        }]
      })
    }

    resource "aws_kms_key" "app" {
      policy = jsonencode({
        Statement = [{
          Effect    = "Allow"
          Principal = "*"          # any AWS account can Decrypt/Encrypt/GenerateDataKey/...
          Action    = "kms:Decrypt"
        }]
      })
    }

A resource policy statement with `"Effect": "Allow"` and `"Principal": "*"` (or
`"Principal": {"AWS": "*"}`) grants the action to every AWS account in existence — and if
the resource isn't otherwise locked down (Block Public Access, a restrictive ACL, key-policy
defaults), to anyone on the internet with no AWS account at all. A `Condition` block can
legitimately narrow a wildcard principal (e.g. `aws:SourceVpce`, `aws:PrincipalOrgID`) —
checkov's own checks spend ~80 lines walking every recognized condition-key shape to decide
whether a specific `Condition` actually narrows the grant. This guard uses a simpler, more
conservative heuristic: any `Condition` present anywhere in the same policy resource is
treated as a plausible narrowing and the statement is not flagged, trading some false
negatives (a `Condition` that doesn't actually narrow anything) for a much lower false
positive rate than trying to re-implement checkov's condition-key allowlist in regex.
CWE-284 (Improper Access Control), OWASP:A01.

Originally scoped to S3 bucket policies (checkov `CKV_AWS_70`); extended to also cover an
`aws_kms_key`'s own `policy` attribute (checkov `CKV_AWS_33`, `KMSKeyWildcardPrincipal.py`)
because it is the exact same `Effect`/`Principal`/`Condition` JSON-policy shape applied to a
different AWS resource type, not a new detection technique — see
`wiki/guards/s3-bucket-policy-wildcard-principal.md` for the KMS-specific
notes (e.g. `Deny` statements are out of scope for both resource types).

Fires HIGH when an `aws_s3_bucket_policy` (or `aws_s3_bucket`), or an `aws_kms_key`,
resource's policy body contains a wildcard `Principal` — either the JSON-string form
(`"Principal": "*"`) or the `jsonencode()` HCL-map form (`Principal = "*"`), including the
nested `{"AWS": "*"}` / `{ AWS = "*" }` shape — AND the resource body contains no
`Condition`/`condition` key at all.

Suppress an audited case (e.g. a deliberately public read bucket, or a `Condition` shape
this heuristic doesn't recognize) with `# security: allow-s3-wildcard-principal` anywhere
in the resource block.

Policy documents (`data "aws_iam_policy_document"`) are judged only when consumed by a
resource that takes a resource policy (`_DOCUMENT_CONSUMER_TYPES`), directly, through another
document's `source_policy_documents` / `override_policy_documents`, or through a `locals`
value. Static limits: a document consumed from a different directory (a module boundary) and
a consumer whose `policy` is built by a function (`merge`, `jsonencode(...)`, a variable)
are not followed and stay silent.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    blank_policy_noise,
    is_nonproduct_path,
    iter_files,
    iter_policy_statement_blocks,
    iter_terraform_resources,
    pragma_present,
    read,
    rel,
    terraform_code_view,
)

_WILDCARD_PRINCIPAL_RESOURCE_TYPES = frozenset(
    {
        "aws_s3_bucket_policy",
        "aws_s3_bucket",
        "aws_kms_key",
        "aws_sns_topic_policy",
        "aws_sqs_queue_policy",
    }
)

# Resource types whose `policy` is an SNS topic / SQS queue access policy (same JSON shape).
_MESSAGING_RESOURCE_TYPES = frozenset({"aws_sns_topic_policy", "aws_sqs_queue_policy"})

# `data "aws_iam_policy_document" "<label>" {` opener; the body is brace-matched by
# `_matching_brace` (the block nests `statement { principals { } condition { } }`).
_IAM_DOC_OPEN = re.compile(r'\bdata\s+"aws_iam_policy_document"\s+"(?P<label>[^"]+)"\s*\{')
_STATEMENT_OPEN = re.compile(r"(?<![\w-])statement\s*\{")
_PRINCIPALS_BLOCK = re.compile(r"(?<![\w-])principals\s*\{(?P<inner>[^{}]*)\}")
_HCL_CONDITION_OPEN = re.compile(r"(?<![\w-])condition\s*\{")
_HCL_EFFECT_DENY = re.compile(r'(?<![\w-])effect\s*=\s*"Deny"')
_HCL_TYPE = re.compile(r'(?<![\w-])type\s*=\s*"([^"]*)"')
_HCL_IDENTIFIERS = re.compile(r'(?<![\w-])identifiers\s*=\s*(\[[^\]]*\]|"[^"]*")')
_QUOTED_STAR = re.compile(r'"\*"')
# `policy = data.aws_iam_policy_document.<label>.json` (optional `[index]`, legacy `"${...}"`
# wrapper), or `policy = local.<name>`. A document is only judged when a resource of
# `_DOCUMENT_CONSUMER_TYPES` consumes it, directly or through composition (another document's
# `source_policy_documents` / `override_policy_documents`) or a `locals` value: the same
# document consumed by e.g. an `aws_vpc_endpoint` policy is a different trust model (the AWS
# default endpoint policy is `principals "*"`).
_DOC_REF = r"data\.aws_iam_policy_document\.(?P<label>[A-Za-z0-9_-]+)(?:\[[^\]\n]*\])?\.json\b"
_LOCAL_REF = r"\blocal\.(?P<local>[A-Za-z0-9_-]+)"
_POLICY_DATA_SOURCE_REF = re.compile(
    r'\bpolicy\s*=\s*(?:"\$\{\s*)?(?:' + _DOC_REF + "|" + _LOCAL_REF + ")"
)
_ANY_REF = re.compile(_DOC_REF + "|" + _LOCAL_REF)
_LOCALS_OPEN = re.compile(r"(?<![\w.-])locals\s*\{")
_LOCAL_ASSIGN = re.compile(r"^[ \t]*([A-Za-z0-9_-]+)[ \t]*=", re.MULTILINE)

# Resource types that take an IAM/resource policy document through a `policy` attribute. Wider
# than the scanned set above: a wildcard-principal document consumed by any of these is a real
# grant. Endpoint/VPC policies (`aws_vpc_endpoint`, `aws_vpc_endpoint_policy`) and trust
# policies (`assume_role_policy`) are deliberately absent: a `principals "*"` there is the
# provider default / a different trust model.
_DOCUMENT_CONSUMER_TYPES = _WILDCARD_PRINCIPAL_RESOURCE_TYPES | frozenset(
    {
        "aws_sns_topic",
        "aws_sqs_queue",
        "aws_ecr_repository_policy",
        "aws_ecrpublic_repository_policy",
        "aws_secretsmanager_secret_policy",
        "aws_efs_file_system_policy",
        "aws_s3_access_point",
        "aws_s3control_bucket_policy",
        "aws_backup_vault_policy",
        "aws_cloudwatch_event_bus_policy",
        "aws_apigateway_rest_api_policy",
        "aws_glue_resource_policy",
    }
)

_Node = tuple[str, Path, str]  # ("doc" | "local", directory, label / local name)


def _ref_nodes(text: str, directory: Path) -> set[_Node]:
    return {
        ("doc", directory, m.group("label")) if m.group("label") else ("local", directory, m.group("local"))
        for m in _ANY_REF.finditer(text)
    }


def _composition_edges(text: str, directory: Path) -> dict[_Node, set[_Node]]:
    """Edges `document -> documents/locals it pulls in` and `local -> what its value refers to`
    for one file (`text` is comment-blanked)."""
    edges: dict[_Node, set[_Node]] = {}
    for doc in _IAM_DOC_OPEN.finditer(text):
        close = _matching_brace(text, doc.end() - 1)
        if close < 0:
            continue
        node: _Node = ("doc", directory, doc.group("label"))
        edges.setdefault(node, set()).update(_ref_nodes(text[doc.end() : close], directory))
    for blk in _LOCALS_OPEN.finditer(text):
        close = _matching_brace(text, blk.end() - 1)
        if close < 0:
            continue
        inner = text[blk.end() : close]
        starts = list(_LOCAL_ASSIGN.finditer(inner))
        for i, m in enumerate(starts):
            end = starts[i + 1].start() if i + 1 < len(starts) else len(inner)
            edges.setdefault(("local", directory, m.group(1)), set()).update(
                _ref_nodes(inner[m.end() : end], directory)
            )
    return edges

# Resource types whose `policy` describes a KMS key policy rather than an S3 bucket policy —
# used only to pick the right wording ("KMS key policy" vs "S3 bucket policy") in the finding
# message below; the detection logic itself is identical for both.
_KMS_RESOURCE_TYPES = frozenset({"aws_kms_key"})

# "Principal": "*"  or  Principal = "*"  (JSON-string or jsonencode HCL-map form).
# The `(?<!Not)` guard stops the substring "Principal" inside `NotPrincipal` (the opposite
# semantics — it EXCLUDES that principal) from matching (#423).
_PRINCIPAL_WILDCARD = re.compile(r'(?<!Not)"?Principal"?\s*[:=]\s*"\*"')
# "Principal": {"AWS": "*"}  or  Principal = { AWS = "*" }, plus the LIST form
# "Principal": {"AWS": ["*"]} / Principal = { AWS = ["*", "arn:..."] } — IAM accepts a list
# wherever it accepts a scalar principal, and a `"*"` element grants to every AWS account just
# the same. The scalar-only pattern missed it entirely (#422).
#
# `\[[^\]]*` lets the `"*"` sit at any position in the list (a wildcard mixed in with real ARNs
# is still a wildcard grant) while `[^\]]` keeps the search inside the brackets. The element is
# matched as the WHOLE quoted token `"*"`, so a scoped ARN that merely ends in a star —
# `"arn:aws:iam::123456789012:role/*"` — does not match: the character before the `*` there is
# `/`, not the opening quote.
_PRINCIPAL_AWS_WILDCARD = re.compile(
    r'(?<!Not)"?Principal"?\s*[:=]\s*\{[^{}]*"?AWS"?\s*[:=]\s*(?:\[[^\]]*)?"\*"', re.DOTALL
)
_CONDITION_PRESENT = re.compile(r'"?Condition"?\s*[:=]', re.IGNORECASE)
# Used to skip a wildcard Principal inside an explicit-DENY statement (a deny-to-everyone is a
# lockdown, not a grant) (#423).
_EFFECT_DENY = re.compile(r'"?Effect"?\s*[:=]\s*"Deny"', re.IGNORECASE)
_PRAGMA = re.compile(r"#\s*security:\s*allow-s3-wildcard-principal")


def _deny_statement_spans(text: str) -> list[tuple[int, int]]:
    """(start, end) offsets of each policy statement block whose Effect is `Deny`, via the
    shared string/comment/heredoc-aware policy walker (PR #446 re-review)."""
    return [
        (start, end)
        for start, end, block in iter_policy_statement_blocks(text)
        if _EFFECT_DENY.search(block)
    ]

_STANDARDS = ["OWASP:A01", "CWE-284"]


def _matching_brace(text: str, open_at: int) -> int:
    """Index of the `}` closing the `{` at `open_at`, skipping double-quoted strings; -1 when
    the block never closes."""
    depth = 0
    i = open_at
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _statement_has_wildcard_principal(statement: str) -> bool:
    """True when an `aws_iam_policy_document` `statement { }` body has a `principals` block of
    `type = "*"`, or `type = "AWS"` with a `"*"` identifier. `not_principals` never matches."""
    for pm in _PRINCIPALS_BLOCK.finditer(statement):
        inner = pm.group("inner")
        tm = _HCL_TYPE.search(inner)
        if tm is None:
            continue
        if tm.group(1) == "*":
            return True
        im = _HCL_IDENTIFIERS.search(inner)
        if tm.group(1) == "AWS" and im is not None and _QUOTED_STAR.search(im.group(1)):
            return True
    return False


class S3BucketPolicyWildcardPrincipalGuard(Guard):
    # Guard id kept stable for check_id/checklist continuity even though the guard now also
    # covers KMS key policies — see wiki/guards/s3-bucket-policy-wildcard-
    # principal.md for why the id wasn't renamed.
    id = "s3-bucket-policy-wildcard-principal"
    title = "Resource policy grants an action to any AWS principal (S3 bucket / KMS key)"
    area = "Cloud & IaC"

    # s3_policy.tf: aws_s3_bucket_policy with Principal = "*" and no Condition ->
    # fires s3-bucket-policy-wildcard-principal. Must NOT contain: allow-s3-wildcard-principal pragma.
    canary_plant = CanaryPlant(
        files={
            "s3_policy.tf": (
                'resource "aws_s3_bucket_policy" "canary" {\n'
                "  bucket = aws_s3_bucket.canary.id\n"
                "  policy = jsonencode({\n"
                "    Statement = [{\n"
                '      Effect    = "Allow"\n'
                '      Principal = "*"\n'
                '      Action    = "s3:GetObject"\n'
                "    }]\n"
                "  })\n"
                "}\n"
            ),
            "sns_topic_policy_wildcard.tf": (
                'resource "aws_sns_topic_policy" "wildcard_principal_canary" {\n'
                "  arn    = aws_sns_topic.wildcard_principal_canary.arn\n"
                "  policy = jsonencode({\n"
                "    Statement = [{\n"
                '      Effect    = "Allow"\n'
                '      Principal = "*"\n'
                '      Action    = "sns:Publish"\n'
                "    }]\n"
                "  })\n"
                "}\n"
            ),
        },
        expects=frozenset({"s3-bucket-policy-wildcard-principal/unconditional-wildcard"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "terraform" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        files = [
            f
            for f in iter_files(root, (".tf",))
            if not is_nonproduct_path(rel(root, f), profile.archive_segments)
        ]
        # (directory, label) of every policy document consumed by a policy-bearing resource,
        # resolved within the resource's own directory, following document composition and
        # `local.*` values to a fixpoint.
        edges: dict[_Node, set[_Node]] = {}
        frontier: list[_Node] = []
        for f in files:
            text = read(f)
            for node, targets in _composition_edges(blank_policy_noise(text), f.parent).items():
                edges.setdefault(node, set()).update(targets)
            for resource_type, _name, _start, body in iter_terraform_resources(text):
                if resource_type not in _DOCUMENT_CONSUMER_TYPES:
                    continue
                body_text = blank_policy_noise("\n".join(line for _, line in body))
                for ref in _POLICY_DATA_SOURCE_REF.finditer(body_text):
                    if ref.group("label"):
                        frontier.append(("doc", f.parent, ref.group("label")))
                    else:
                        frontier.append(("local", f.parent, ref.group("local")))
        reached: set[_Node] = set()
        while frontier:
            node = frontier.pop()
            if node in reached:
                continue
            reached.add(node)
            frontier.extend(edges.get(node, ()))
        consumed = {(d, name) for kind, d, name in reached if kind == "doc"}
        for f in files:
            out.extend(self._scan(root, f, consumed))
        return out

    def _scan(self, root: Path, f: Path, consumed: set[tuple[Path, str]]) -> list[Finding]:
        out: list[Finding] = []
        text = read(f)
        for resource_type, resource_name, _start, body in iter_terraform_resources(text):
            if resource_type not in _WILDCARD_PRINCIPAL_RESOURCE_TYPES:
                continue
            raw_body = "\n".join(line for _, line in body)
            if pragma_present(_PRAGMA, raw_body, dialect="hcl"):
                continue
            # Search a comment-blanked view (pragma handled on the comment-only view above, #424) so a
            # commented `# Condition ...` can't suppress a real wildcard finding, and a
            # commented-out `Principal = "*"` can't spuriously fire. Blank, don't drop, so
            # the match-offset -> line-number mapping below stays valid.
            body_text = "\n".join(
                "" if line.lstrip().startswith(("#", "//")) else line for _, line in body
            )
            if _CONDITION_PRESENT.search(body_text):
                continue
            # Resource-type-aware wording only — the detection logic above is identical for
            # an S3 bucket policy and a KMS key policy (same Effect/Principal/Condition JSON
            # shape, see checkov's CKV_AWS_70 vs CKV_AWS_33).
            # The S3 wording is held BYTE-IDENTICAL to what this rule shipped before KMS support
            # was added. `Finding.fingerprint()` hashes `message[:120]`, so rewording an
            # already-released finding silently invalidates every downstream baseline and pinned
            # exception keyed to it: the waived HIGH resurfaces on upgrade and breaks an adopter's
            # CI with no change on their end. Only the NEW KMS branch may word itself freely.
            if resource_type in _KMS_RESOURCE_TYPES:
                policy_message = (
                    f"`{resource_type}.{resource_name}`'s KMS key policy grants an action to "
                    '`Principal: "*"` — every AWS account in existence, and to '
                    "anyone with the right IAM permissions elsewhere in the account if the "
                    "key isn't otherwise locked down. No `Condition` was "
                    "found anywhere in this policy to narrow the grant."
                )
            elif resource_type in _MESSAGING_RESOURCE_TYPES:
                policy_message = (
                    f"`{resource_type}.{resource_name}`'s access policy grants an action to "
                    '`Principal: "*"` — any AWS account can publish to / send to / read from '
                    "this topic or queue (and anyone, if the policy is the only gate). No "
                    "`Condition` (e.g. `aws:SourceArn` / `aws:SourceAccount`) was found "
                    "anywhere in this policy to narrow the grant."
                )
            else:
                policy_message = (
                    f"`{resource_type}.{resource_name}`'s policy grants an action to "
                    '`Principal: "*"` — every AWS account in existence, and to '
                    "anyone on the internet if the bucket isn't otherwise locked down "
                    "(Block Public Access, a restrictive ACL). No `Condition` was "
                    "found anywhere in this policy to narrow the grant."
                )
            # Search the whole block as one blob — the nested `Principal = { AWS = "*" }`
            # form commonly spans multiple physical lines, so a per-line search would miss it.
            matches = list(_PRINCIPAL_WILDCARD.finditer(body_text)) + list(
                _PRINCIPAL_AWS_WILDCARD.finditer(body_text)
            )
            deny_spans = _deny_statement_spans(body_text)
            seen_lines: set[int] = set()
            for m in matches:
                if any(s <= m.start() < e for s, e in deny_spans):
                    continue  # wildcard Principal inside an explicit Deny — a lockdown, not a grant
                body_index = body_text.count("\n", 0, m.start())
                lineno, line_text = body[body_index]
                if lineno in seen_lines or line_text.lstrip().startswith("#"):
                    continue
                seen_lines.add(lineno)
                out.append(
                    Finding(
                        check_id=self.id,
                        severity="high",
                        title=self.title,
                        location=f"{rel(root, f)}:{lineno}",
                        message=policy_message,
                        remediation=(
                            "Scope `Principal` to specific account IDs, IAM roles, or a "
                            "service principal, or add a `Condition` that genuinely narrows "
                            "the grant (e.g. `aws:SourceVpce`, `aws:PrincipalOrgID`, "
                            "`aws:PrincipalArn`). Suppress an audited exception with "
                            "`# security: allow-s3-wildcard-principal` anywhere in the block."
                        ),
                        rule="s3-bucket-policy-wildcard-principal/unconditional-wildcard",
                        standards=list(_STANDARDS),
                    )
                )
        out.extend(self._scan_policy_documents(root, f, text, consumed))
        return out

    def _scan_policy_documents(
        self, root: Path, f: Path, text: str, consumed: set[tuple[Path, str]]
    ) -> list[Finding]:
        """`data "aws_iam_policy_document"` statements with a wildcard `principals` block and no
        `condition` block of their own (a Deny statement is a lockdown, not a grant). Only a
        document consumed by a covered resource type (`consumed`) is judged."""
        out: list[Finding] = []
        code = terraform_code_view(text)
        for doc in _IAM_DOC_OPEN.finditer(code):
            if (f.parent, doc.group("label")) not in consumed:
                continue
            doc_close = _matching_brace(code, doc.end() - 1)
            if doc_close < 0:
                continue
            doc_raw = text[doc.start() : doc_close + 1]
            if pragma_present(_PRAGMA, doc_raw, dialect="hcl"):
                continue
            pos = doc.end()
            while True:
                st = _STATEMENT_OPEN.search(code, pos, doc_close)
                if st is None:
                    break
                st_close = _matching_brace(code, st.end() - 1)
                if st_close < 0 or st_close > doc_close:
                    break
                pos = st_close + 1
                body = code[st.end() : st_close]
                if _HCL_EFFECT_DENY.search(body) or _HCL_CONDITION_OPEN.search(body):
                    continue
                if not _statement_has_wildcard_principal(body):
                    continue
                lineno = code.count("\n", 0, st.start()) + 1
                out.append(
                    Finding(
                        check_id=self.id,
                        severity="high",
                        title=self.title,
                        location=f"{rel(root, f)}:{lineno}",
                        message=(
                            f"`data.aws_iam_policy_document.{doc.group('label')}` has an Allow "
                            'statement with a wildcard principal (`type = "*"` / '
                            '`identifiers = ["*"]`) and no `condition` block — it grants the '
                            "action to every AWS account in existence to whichever resource "
                            "policy consumes this document."
                        ),
                        remediation=(
                            "Scope `principals` to specific accounts, roles or a service "
                            "principal, or add a `condition` block that narrows the grant "
                            "(`aws:SourceArn`, `aws:SourceAccount`, `aws:PrincipalOrgID`). "
                            "Suppress an audited exception with "
                            "`# security: allow-s3-wildcard-principal` anywhere in the block."
                        ),
                        rule="s3-bucket-policy-wildcard-principal/unconditional-wildcard",
                        standards=list(_STANDARDS),
                    )
                )
        return out
