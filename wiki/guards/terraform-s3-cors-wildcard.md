---
type: Guard
title: "terraform-s3-cors-wildcard"
description: "S3 bucket CORS rule allows any origin to write."
timestamp: "2026-11-21T10:00:00+08:00"
guard_id: "terraform-s3-cors-wildcard"
checklist_section: ["6a"]
standards: ["CWE-942", "OWASP:A05"]
---

# S3 bucket CORS rule allows any origin to write

## The threat

A CORS rule with `allowed_origins = ["*"]` tells browsers that any website may call the
bucket from a user's page. With only `GET`/`HEAD` that is the normal shape of a public
static-asset bucket. Add `PUT`, `POST` or `DELETE` and any site a victim visits can write to
or delete from the bucket with whatever credentials the browser holds for it (a presigned URL,
a cookie-authenticated proxy).

```hcl
resource "aws_s3_bucket_cors_configuration" "assets" {
  bucket = aws_s3_bucket.assets.id
  cors_rule {
    allowed_origins = ["*"]
    allowed_methods = ["GET", "PUT", "POST"]
  }
}
```

Mined from KICS's `s3_bucket_with_unsecured_cors_rule` query [4], narrowed to its
high-confidence form. KICS also fires on `allowed_headers = ["*"]` and on all five methods
being allowed; both are routine and are deliberately not flagged here.

## Detection design

1. `applies()` gate: `"terraform" in profile.features`.
2. `iter_terraform_resources()` isolates `aws_s3_bucket_cors_configuration` and `aws_s3_bucket`
   (the legacy inline `cors_rule`). Each `cors_rule { ... }` block is extracted with brace
   matching from the comment-blanked view, so a second rule is judged on its own.
3. A rule fires when its `allowed_origins` list (single or multi-line) contains `"*"` and its
   `allowed_methods` list contains `PUT`, `POST` or `DELETE` (case-insensitive).
4. Severity MEDIUM. Inline opt-out: `# security: allow-s3-cors-wildcard`. Rule id:
   `terraform-s3-cors-wildcard/wildcard-origin-write`. Standards: `["OWASP:A05", "CWE-942"]`.

## When NOT to flag

- `*` origin with only `GET`/`HEAD`.
- Specific origins, whatever the methods.
- `allowed_headers = ["*"]` alone.
- Commented-out lines.

## Tests

| Test | What it checks |
|---|---|
| `test_s3_cors_wildcard_flags_star_origin_with_write_method` | Positive (**verified_by**). |
| `test_s3_cors_wildcard_flags_multiline_lists_and_legacy_inline_rule` | Bypass: multi-line lists, lower-case methods, inline rule. |
| `test_s3_cors_wildcard_silent_for_read_only_methods` | FP-bait: public static-asset bucket. |
| `test_s3_cors_wildcard_silent_for_specific_origin` / `_on_wildcard_header_only` | FP-bait. |
| `test_s3_cors_wildcard_second_rule_is_checked` | Per-rule evaluation. |
| `test_s3_cors_wildcard_comment_and_pragma` | Comment and pragma handling. |
| `test_s3_cors_wildcard_applies_gate` | `applies()` gate. |

## Known bypasses

- Origins or methods supplied through variables or locals are not resolved.
- A bucket defined in a module is not seen.

## What this guard does NOT prove

CORS only governs browsers; it does not prove the bucket accepts unauthenticated writes. The
finding marks a permissive policy that a stolen or ambient credential can exploit cross-site.

# Examples

```hcl
# Flags
cors_rule {
  allowed_origins = ["*"]
  allowed_methods = ["PUT"]
}

# Silent
cors_rule {
  allowed_origins = ["*"]
  allowed_methods = ["GET", "HEAD"]
}
```

# Citations

[1] agentsec checklist item `6a-s3-cors-wildcard-origin` (§6a)
[2] CWE-942
[3] OWASP:A05
[4] KICS, `assets/queries/terraform/aws/s3_bucket_with_unsecured_cors_rule`,
https://github.com/Checkmarx/kics
