from __future__ import annotations

from agentsec.guards.terraform_s3_cors_wildcard import TerraformS3CorsWildcardGuard
from tests.guards._common import *  # noqa: F401,F403


def _run(tmp_path: Path, rule_body: str, rtype: str = "aws_s3_bucket_cors_configuration") -> list[Finding]:
    (tmp_path / "s3.tf").write_text(
        f'resource "{rtype}" "assets" {{\n'
        "  bucket = aws_s3_bucket.assets.id\n"
        "  cors_rule {\n"
        f"{rule_body}"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    return TerraformS3CorsWildcardGuard().run(tmp_path, profile)


def test_s3_cors_wildcard_flags_star_origin_with_write_method(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        '    allowed_origins = ["*"]\n    allowed_methods = ["GET", "PUT", "POST", "DELETE"]\n',
    )
    assert [f.rule for f in findings] == ["terraform-s3-cors-wildcard/wildcard-origin-write"]
    assert findings[0].severity == "medium"


def test_s3_cors_wildcard_flags_multiline_lists_and_legacy_inline_rule(tmp_path: Path) -> None:
    # bypass: multi-line lists, lower-case methods, and the legacy inline rule on aws_s3_bucket
    body = (
        "    allowed_origins = [\n"
        '      "*",\n'
        "    ]\n"
        "    allowed_methods = [\n"
        '      "get",\n'
        '      "put",\n'
        "    ]\n"
    )
    assert len(_run(tmp_path, body)) == 1
    assert len(_run(tmp_path, body, rtype="aws_s3_bucket")) == 1


def test_s3_cors_wildcard_silent_for_read_only_methods(tmp_path: Path) -> None:
    assert _run(tmp_path, '    allowed_origins = ["*"]\n    allowed_methods = ["GET", "HEAD"]\n') == []


def test_s3_cors_wildcard_silent_for_specific_origin(tmp_path: Path) -> None:
    body = '    allowed_origins = ["https://app.example.com"]\n    allowed_methods = ["PUT", "POST"]\n'
    assert _run(tmp_path, body) == []


def test_s3_cors_wildcard_silent_on_wildcard_header_only(tmp_path: Path) -> None:
    body = (
        '    allowed_origins = ["https://app.example.com"]\n'
        '    allowed_headers = ["*"]\n'
        '    allowed_methods = ["GET"]\n'
    )
    assert _run(tmp_path, body) == []


def test_s3_cors_wildcard_second_rule_is_checked(tmp_path: Path) -> None:
    (tmp_path / "s3.tf").write_text(
        'resource "aws_s3_bucket_cors_configuration" "assets" {\n'
        "  cors_rule {\n"
        '    allowed_origins = ["https://a.example.com"]\n'
        '    allowed_methods = ["PUT"]\n'
        "  }\n"
        "  cors_rule {\n"
        '    allowed_origins = ["*"]\n'
        '    allowed_methods = ["DELETE"]\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    assert len(TerraformS3CorsWildcardGuard().run(tmp_path, profile)) == 1


def test_s3_cors_wildcard_comment_and_pragma(tmp_path: Path) -> None:
    commented = '    # allowed_origins = ["*"]\n    allowed_origins = ["https://x.example.com"]\n    allowed_methods = ["PUT"]\n'
    assert _run(tmp_path, commented) == []
    pragma = '    # security: allow-s3-cors-wildcard\n    allowed_origins = ["*"]\n    allowed_methods = ["PUT"]\n'
    assert _run(tmp_path, pragma) == []


def test_s3_cors_wildcard_applies_gate() -> None:
    guard = TerraformS3CorsWildcardGuard()
    assert guard.applies(mkprofile(Path("/tmp"), features={"python"})) is False
    assert guard.applies(mkprofile(Path("/tmp"), features={"terraform"})) is True
