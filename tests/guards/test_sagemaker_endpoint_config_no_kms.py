from __future__ import annotations

from agentsec.guards.sagemaker_endpoint_config_no_kms import SagemakerEndpointConfigNoKmsGuard
from tests.guards._common import *  # noqa: F401,F403


def _run(tmp_path: Path, extra: str = "") -> list[Finding]:
    (tmp_path / "sm.tf").write_text(
        'resource "aws_sagemaker_endpoint_configuration" "inference" {\n'
        '  name = "inference"\n'
        f"{extra}"
        "  production_variants {\n"
        '    variant_name  = "primary"\n'
        '    instance_type = "ml.m5.large"\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    return SagemakerEndpointConfigNoKmsGuard().run(tmp_path, profile)


def test_sagemaker_endpoint_config_flags_missing_kms_key(tmp_path: Path) -> None:
    findings = _run(tmp_path)
    assert [f.rule for f in findings] == ["sagemaker-endpoint-config-no-kms/missing-kms-key"]
    assert findings[0].severity == "medium"


def test_sagemaker_endpoint_config_flags_empty_or_null_key(tmp_path: Path) -> None:
    for line in ('  kms_key_arn = ""\n', "  kms_key_arn = null\n"):
        assert len(_run(tmp_path, line)) == 1, line


def test_sagemaker_endpoint_config_silent_when_key_set(tmp_path: Path) -> None:
    for line in (
        "  kms_key_arn = var.kms\n",
        "  kms_key_arn = aws_kms_key.sm.arn\n",
        '  kms_key_arn = "${aws_kms_key.sm.arn}"\n',
    ):
        assert _run(tmp_path, line) == [], line


def test_sagemaker_endpoint_config_nested_kms_key_does_not_count(tmp_path: Path) -> None:
    # bypass: a kms_key_arn inside data_capture_config encrypts captured data, not the volume
    findings = _run(
        tmp_path,
        "  data_capture_config {\n"
        "    kms_key_id = aws_kms_key.sm.arn\n"
        "    kms_key_arn = aws_kms_key.sm.arn\n"
        "  }\n",
    )
    assert len(findings) == 1


def test_sagemaker_endpoint_config_comment_does_not_suppress(tmp_path: Path) -> None:
    assert len(_run(tmp_path, "  # kms_key_arn = aws_kms_key.sm.arn\n")) == 1


def test_sagemaker_endpoint_config_pragma_silences(tmp_path: Path) -> None:
    assert _run(tmp_path, "  # security: allow-sagemaker-endpoint-unencrypted\n") == []


def test_sagemaker_endpoint_config_silent_on_notebook_instance(tmp_path: Path) -> None:
    (tmp_path / "nb.tf").write_text(
        'resource "aws_sagemaker_notebook_instance" "nb" {\n  instance_type = "ml.t3.medium"\n}\n',
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    assert SagemakerEndpointConfigNoKmsGuard().run(tmp_path, profile) == []


def test_sagemaker_endpoint_config_applies_gate() -> None:
    guard = SagemakerEndpointConfigNoKmsGuard()
    assert guard.applies(mkprofile(Path("/tmp"), features={"python"})) is False
    assert guard.applies(mkprofile(Path("/tmp"), features={"terraform"})) is True
