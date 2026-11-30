from __future__ import annotations

from agentsec.guards.eks_cluster_public_endpoint import EksClusterPublicEndpointGuard
from tests.guards._common import *  # noqa: F401,F403

_OPEN = "eks-cluster-public-endpoint/public-endpoint-open"
_RESTRICTED = "eks-cluster-public-endpoint/public-endpoint-restricted"


def _run(tmp_path: Path, tf: str) -> list:
    (tmp_path / "main.tf").write_text(tf, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    return EksClusterPublicEndpointGuard().run(tmp_path, profile)


def _cluster(*vpc_lines: str, extra: str = "") -> str:
    body = "".join(f"    {ln}\n" for ln in vpc_lines)
    return (
        'resource "aws_eks_cluster" "main" {\n'
        '  name     = "main"\n'
        "  role_arn = aws_iam_role.eks.arn\n"
        f"{extra}"
        "  vpc_config {\n"
        "    subnet_ids = var.subnet_ids\n"
        f"{body}"
        "  }\n"
        "}\n"
    )


def test_eks_default_public_endpoint_fires_open(tmp_path: Path) -> None:
    findings = _run(tmp_path, _cluster())
    assert [f.rule for f in findings] == [_OPEN]
    assert findings[0].severity == "high"


def test_eks_explicit_public_true_and_world_cidrs_fire_open(tmp_path: Path) -> None:
    tf = _cluster("endpoint_public_access = true", 'public_access_cidrs = ["0.0.0.0/0"]')
    assert [f.rule for f in _run(tmp_path, tf)] == [_OPEN]


def test_eks_public_with_restricted_cidrs_fires_medium(tmp_path: Path) -> None:
    findings = _run(tmp_path, _cluster('public_access_cidrs = ["203.0.113.0/24"]'))
    assert [f.rule for f in findings] == [_RESTRICTED]
    assert findings[0].severity == "medium"


def test_eks_mixed_cidrs_with_world_range_fire_open(tmp_path: Path) -> None:
    tf = _cluster('public_access_cidrs = ["203.0.113.0/24", "0.0.0.0/0"]')
    assert [f.rule for f in _run(tmp_path, tf)] == [_OPEN]


def test_eks_private_endpoint_silent(tmp_path: Path) -> None:
    tf = _cluster("endpoint_public_access  = false", "endpoint_private_access = true")
    assert _run(tmp_path, tf) == []


def test_eks_variable_values_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, _cluster("endpoint_public_access = var.public")) == []
    assert _run(tmp_path, _cluster("public_access_cidrs = var.cidrs")) == []


def test_eks_commented_private_flag_does_not_suppress(tmp_path: Path) -> None:
    findings = _run(tmp_path, _cluster("# endpoint_public_access = false"))
    assert [f.rule for f in findings] == [_OPEN]


def test_eks_interpolated_subnet_does_not_hide_private_flag(tmp_path: Path) -> None:
    tf = _cluster(
        'subnet_ids = ["${var.a}", "${var.b}"]', "endpoint_public_access = false"
    )
    assert _run(tmp_path, tf) == []


def test_eks_pragma_silences(tmp_path: Path) -> None:
    assert _run(tmp_path, _cluster(extra="  # security: allow-eks-public-endpoint\n")) == []


def test_eks_unrelated_resource_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, 'resource "aws_eks_node_group" "n" {\n  node_group_name = "n"\n}\n') == []


def test_eks_applies_gate(tmp_path: Path) -> None:
    g = EksClusterPublicEndpointGuard()
    assert not g.applies(mkprofile(tmp_path, features=set(), python_dirs=["."]))
    assert g.applies(mkprofile(tmp_path, features={"terraform"}, python_dirs=["."]))


def test_eks_multiline_public_access_cidrs_with_world_is_open(tmp_path: Path) -> None:
    tf = _cluster('public_access_cidrs = [\n      "0.0.0.0/0",\n    ]')
    assert [f.rule for f in _run(tmp_path, tf)] == [_OPEN]


def test_eks_multiline_public_access_cidrs_restricted(tmp_path: Path) -> None:
    tf = _cluster('public_access_cidrs = [\n      "203.0.113.0/24",\n      "198.51.100.7/32",\n    ]')
    assert [f.rule for f in _run(tmp_path, tf)] == [_RESTRICTED]


def test_eks_interpolated_public_access_cidrs_is_skipped(tmp_path: Path) -> None:
    assert _run(tmp_path, _cluster("public_access_cidrs = var.cidrs")) == []


def test_eks_interpolated_list_entry_is_skipped_but_literal_world_still_fires(
    tmp_path: Path,
) -> None:
    assert _run(tmp_path, _cluster('public_access_cidrs = ["${var.x}"]')) == []
    assert _run(tmp_path, _cluster('public_access_cidrs = ["${var.x}", "10.0.0.0/8"]')) == []
    tf = _cluster('public_access_cidrs = ["0.0.0.0/0", "${var.x}"]')
    assert [f.rule for f in _run(tmp_path, tf)] == [_OPEN]
