from __future__ import annotations

from agentsec.guards.sagemaker_notebook_exposure import SagemakerNotebookExposureGuard
from tests.guards._common import *  # noqa: F401,F403

_ROOT = "sagemaker-notebook-exposure/root-access"
_INTERNET = "sagemaker-notebook-exposure/direct-internet-access"
_ISOLATION = "sagemaker-notebook-exposure/model-network-isolation"


def _run(tmp_path: Path, tf: str) -> list:
    (tmp_path / "main.tf").write_text(tf, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    return SagemakerNotebookExposureGuard().run(tmp_path, profile)


def _nb(*lines: str) -> str:
    body = "".join(f"  {ln}\n" for ln in lines)
    return (
        'resource "aws_sagemaker_notebook_instance" "nb" {\n'
        '  name          = "nb"\n'
        '  instance_type = "ml.t3.medium"\n'
        f"{body}}}\n"
    )


def _model(*lines: str) -> str:
    body = "".join(f"  {ln}\n" for ln in lines)
    return f'resource "aws_sagemaker_model" "m" {{\n  name = "m"\n{body}}}\n'


def test_sagemaker_notebook_defaults_fire_both_rules(tmp_path: Path) -> None:
    findings = _run(tmp_path, _nb())
    assert {f.rule for f in findings} == {_ROOT, _INTERNET}
    assert all(f.severity == "medium" for f in findings)


def test_sagemaker_notebook_explicit_enabled_fires(tmp_path: Path) -> None:
    tf = _nb('root_access = "Enabled"', 'direct_internet_access = "Enabled"')
    assert {f.rule for f in _run(tmp_path, tf)} == {_ROOT, _INTERNET}


def test_sagemaker_notebook_hardened_silent(tmp_path: Path) -> None:
    tf = _nb('root_access = "Disabled"', 'direct_internet_access = "Disabled"')
    assert _run(tmp_path, tf) == []


def test_sagemaker_notebook_rules_are_independent(tmp_path: Path) -> None:
    only_root = _nb('root_access = "Disabled"')
    assert [f.rule for f in _run(tmp_path, only_root)] == [_INTERNET]
    only_net = _nb('direct_internet_access = "Disabled"')
    assert [f.rule for f in _run(tmp_path, only_net)] == [_ROOT]


def test_sagemaker_notebook_variable_values_stay_silent(tmp_path: Path) -> None:
    tf = _nb("root_access = var.root", "direct_internet_access = var.net")
    assert _run(tmp_path, tf) == []


def test_sagemaker_notebook_commented_disabled_does_not_suppress(tmp_path: Path) -> None:
    tf = _nb('# root_access = "Disabled"', 'direct_internet_access = "Disabled"')
    assert [f.rule for f in _run(tmp_path, tf)] == [_ROOT]


def test_sagemaker_notebook_tag_named_root_access_not_confused(tmp_path: Path) -> None:
    tf = _nb('root_access = "Disabled"', 'direct_internet_access = "Disabled"',
             "tags = {", '  root_access = "Enabled"', "}")
    assert _run(tmp_path, tf) == []


def test_sagemaker_model_without_isolation_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, _model())
    assert [f.rule for f in findings] == [_ISOLATION]
    assert findings[0].severity == "medium"


def test_sagemaker_model_isolation_false_fires_true_and_variable_silent(tmp_path: Path) -> None:
    assert [f.rule for f in _run(tmp_path, _model("enable_network_isolation = false"))] == [
        _ISOLATION
    ]
    assert _run(tmp_path, _model("enable_network_isolation = true")) == []
    assert _run(tmp_path, _model("enable_network_isolation = var.iso")) == []


def test_sagemaker_exposure_pragma_silences(tmp_path: Path) -> None:
    assert _run(tmp_path, _nb("# security: allow-sagemaker-exposure")) == []
    assert _run(tmp_path, _model("# security: allow-sagemaker-exposure")) == []


def test_sagemaker_exposure_unrelated_resource_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n') == []


def test_sagemaker_exposure_applies_gate(tmp_path: Path) -> None:
    g = SagemakerNotebookExposureGuard()
    assert not g.applies(mkprofile(tmp_path, features=set(), python_dirs=["."]))
    assert g.applies(mkprofile(tmp_path, features={"terraform"}, python_dirs=["."]))
