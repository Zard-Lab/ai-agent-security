from __future__ import annotations

from agentsec.guards.ec2_imdsv2_not_required import Ec2Imdsv2NotRequiredGuard
from tests.guards._common import *  # noqa: F401,F403

_OPTIONAL = "ec2-imdsv2-not-required/tokens-optional"
_MISSING = "ec2-imdsv2-not-required/metadata-options-missing"


def _run(tmp_path: Path, tf: str, extra: dict[str, str] | None = None) -> list:
    (tmp_path / "main.tf").write_text(tf, encoding="utf-8")
    for name, content in (extra or {}).items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    return Ec2Imdsv2NotRequiredGuard().run(tmp_path, profile)


def _instance(*lines: str, rtype: str = "aws_instance") -> str:
    body = "".join(f"  {ln}\n" for ln in lines)
    return f'resource "{rtype}" "app" {{\n  instance_type = "t3.micro"\n{body}}}\n'


def test_imdsv2_flags_explicit_optional(tmp_path: Path) -> None:
    findings = _run(
        tmp_path, _instance("metadata_options {", '  http_tokens = "optional"', "}")
    )
    assert [f.rule for f in findings] == [_OPTIONAL]
    assert findings[0].severity == "high"
    assert findings[0].location.endswith("main.tf:4")


def test_imdsv2_flags_missing_block_on_instance_and_launch_template(tmp_path: Path) -> None:
    for rtype in ("aws_instance", "aws_launch_template"):
        findings = _run(tmp_path, _instance(rtype=rtype))
        assert [f.rule for f in findings] == [_MISSING]
        assert findings[0].severity == "medium"


def test_imdsv2_flags_block_without_http_tokens(tmp_path: Path) -> None:
    findings = _run(
        tmp_path, _instance("metadata_options {", "  http_put_response_hop_limit = 1", "}")
    )
    assert [f.rule for f in findings] == [_OPTIONAL]


def test_imdsv2_flags_launch_template_optional(tmp_path: Path) -> None:
    tf = _instance(
        "metadata_options {", '  http_endpoint = "enabled"', '  http_tokens   = "optional"', "}",
        rtype="aws_launch_template",
    )
    assert [f.rule for f in _run(tmp_path, tf)] == [_OPTIONAL]


def test_imdsv2_silent_when_required(tmp_path: Path) -> None:
    tf = _instance("metadata_options {", '  http_tokens = "required"', "}")
    assert _run(tmp_path, tf) == []


def test_imdsv2_silent_when_endpoint_disabled_or_variable_or_dynamic(tmp_path: Path) -> None:
    disabled = _instance("metadata_options {", '  http_endpoint = "disabled"', "}")
    assert _run(tmp_path, disabled) == []
    var = _instance("metadata_options {", "  http_tokens = var.tokens", "}")
    assert _run(tmp_path, var) == []
    dyn = _instance('dynamic "metadata_options" {', "  for_each = var.md", "  content {}", "}")
    assert _run(tmp_path, dyn) == []


def test_imdsv2_silent_for_instance_using_launch_template_block(tmp_path: Path) -> None:
    tf = _instance("launch_template {", "  id = aws_launch_template.app.id", "}")
    assert _run(tmp_path, tf) == []


def test_imdsv2_silent_when_account_default_requires_it(tmp_path: Path) -> None:
    defaults = (
        'resource "aws_ec2_instance_metadata_defaults" "this" {\n'
        '  http_tokens = "required"\n'
        "}\n"
    )
    assert _run(tmp_path, _instance(), {"defaults.tf": defaults}) == []


def test_imdsv2_account_default_optional_does_not_suppress(tmp_path: Path) -> None:
    defaults = (
        'resource "aws_ec2_instance_metadata_defaults" "this" {\n'
        '  http_tokens = "optional"\n'
        "}\n"
    )
    assert [f.rule for f in _run(tmp_path, _instance(), {"defaults.tf": defaults})] == [_MISSING]


def test_imdsv2_commented_required_does_not_suppress(tmp_path: Path) -> None:
    tf = _instance("metadata_options {", '  # http_tokens = "required"', '  http_tokens = "optional"', "}")
    assert [f.rule for f in _run(tmp_path, tf)] == [_OPTIONAL]


def test_imdsv2_pragma_silences(tmp_path: Path) -> None:
    tf = _instance("# security: allow-ec2-imdsv1")
    assert _run(tmp_path, tf) == []


def test_imdsv2_unrelated_resource_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n') == []


def test_imdsv2_applies_gate(tmp_path: Path) -> None:
    g = Ec2Imdsv2NotRequiredGuard()
    assert not g.applies(mkprofile(tmp_path, features=set(), python_dirs=["."]))
    assert g.applies(mkprofile(tmp_path, features={"terraform"}, python_dirs=["."]))
