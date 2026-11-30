from __future__ import annotations

from agentsec.guards.cloudfront_viewer_protocol_allow_all import (
    CloudfrontViewerProtocolAllowAllGuard,
)
from tests.guards._common import *  # noqa: F401,F403

_RULE = "cloudfront-viewer-protocol-allow-all/allow-all"


def _run(tmp_path: Path, tf: str) -> list:
    (tmp_path / "main.tf").write_text(tf, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    return CloudfrontViewerProtocolAllowAllGuard().run(tmp_path, profile)


def _behavior(kind: str, policy: str) -> str:
    return (
        f"  {kind} {{\n"
        + ("    path_pattern = \"/api/*\"\n" if kind == "ordered_cache_behavior" else "")
        + f'    viewer_protocol_policy = "{policy}"\n'
        '    target_origin_id       = "origin"\n'
        "  }\n"
    )


def _dist(*behaviors: str) -> str:
    return 'resource "aws_cloudfront_distribution" "d" {\n  enabled = true\n' + "".join(
        behaviors
    ) + "}\n"


def test_cloudfront_default_behavior_allow_all_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, _dist(_behavior("default_cache_behavior", "allow-all")))
    assert [f.rule for f in findings] == [_RULE]
    assert findings[0].severity == "medium"
    assert findings[0].location.endswith("main.tf:4")


def test_cloudfront_ordered_behavior_allow_all_fires(tmp_path: Path) -> None:
    tf = _dist(
        _behavior("default_cache_behavior", "redirect-to-https"),
        _behavior("ordered_cache_behavior", "allow-all"),
    )
    assert [f.rule for f in _run(tmp_path, tf)] == [_RULE]


def test_cloudfront_each_offending_behavior_fires(tmp_path: Path) -> None:
    tf = _dist(
        _behavior("default_cache_behavior", "allow-all"),
        _behavior("ordered_cache_behavior", "allow-all"),
    )
    assert len(_run(tmp_path, tf)) == 2


def test_cloudfront_https_policies_silent(tmp_path: Path) -> None:
    for policy in ("redirect-to-https", "https-only"):
        tf = _dist(
            _behavior("default_cache_behavior", policy),
            _behavior("ordered_cache_behavior", policy),
        )
        assert _run(tmp_path, tf) == []


def test_cloudfront_variable_silent(tmp_path: Path) -> None:
    tf = _dist(
        "  default_cache_behavior {\n    viewer_protocol_policy = var.policy\n  }\n"
    )
    assert _run(tmp_path, tf) == []


def test_cloudfront_commented_allow_all_silent(tmp_path: Path) -> None:
    tf = _dist(
        "  default_cache_behavior {\n"
        '    # viewer_protocol_policy = "allow-all"\n'
        '    viewer_protocol_policy = "redirect-to-https"\n'
        "  }\n"
    )
    assert _run(tmp_path, tf) == []


def test_cloudfront_allow_all_outside_a_cache_behavior_silent(tmp_path: Path) -> None:
    tf = _dist(
        "  custom_error_response {\n"
        '    viewer_protocol_policy = "allow-all"\n'
        "  }\n"
    )
    assert _run(tmp_path, tf) == []


def test_cloudfront_nested_block_before_attribute_still_fires(tmp_path: Path) -> None:
    tf = _dist(
        "  default_cache_behavior {\n"
        "    forwarded_values {\n"
        "      query_string = false\n"
        "      cookies {\n        forward = \"none\"\n      }\n"
        "    }\n"
        '    viewer_protocol_policy = "allow-all"\n'
        "  }\n"
    )
    assert [f.rule for f in _run(tmp_path, tf)] == [_RULE]


def test_cloudfront_pragma_silences(tmp_path: Path) -> None:
    tf = _dist(
        "  default_cache_behavior {\n"
        "    # security: allow-cloudfront-allow-all\n"
        '    viewer_protocol_policy = "allow-all"\n'
        "  }\n"
    )
    assert _run(tmp_path, tf) == []


def test_cloudfront_unrelated_resource_silent(tmp_path: Path) -> None:
    tf = 'resource "aws_lb_listener" "l" {\n  viewer_protocol_policy = "allow-all"\n}\n'
    assert _run(tmp_path, tf) == []


def test_cloudfront_applies_gate(tmp_path: Path) -> None:
    g = CloudfrontViewerProtocolAllowAllGuard()
    assert not g.applies(mkprofile(tmp_path, features=set(), python_dirs=["."]))
    assert g.applies(mkprofile(tmp_path, features={"terraform"}, python_dirs=["."]))
