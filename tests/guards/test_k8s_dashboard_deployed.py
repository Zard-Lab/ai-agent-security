from __future__ import annotations

from agentsec.guards.k8s_dashboard_deployed import K8sDashboardDeployedGuard
from tests.guards._common import *  # noqa: F401,F403


def _k8s_prof(root: Path) -> StackProfile:
    return mkprofile(root, features={"k8s"})


def _deploy(container_extra: str = "", meta_extra: str = "", image: str = "nginx") -> str:
    return (
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\n"
        f"{meta_extra}"
        "spec:\n  template:\n    spec:\n      containers:\n      - name: app\n"
        f"        image: {image}\n{container_extra}"
    )


def _run(tmp_path: Path, text: str) -> list[Finding]:
    (tmp_path / "dash.yaml").write_text(text, encoding="utf-8")
    return K8sDashboardDeployedGuard().run(tmp_path, _k8s_prof(tmp_path))


def test_k8s_dashboard_flags_kubernetesui_image(tmp_path: Path) -> None:
    findings = _run(tmp_path, _deploy(image="kubernetesui/dashboard:v2.7.0"))
    assert [f.rule for f in findings] == ["k8s-dashboard-deployed/dashboard-image-or-label"]
    assert findings[0].severity == "low"


def test_k8s_dashboard_flags_legacy_registry_and_quoted_image(tmp_path: Path) -> None:
    # bypass: a mirrored registry path and a quoted value
    assert len(_run(tmp_path, _deploy(image='"registry.local/k8s/kubernetes-dashboard-amd64:v1.10.1"'))) == 1


def test_k8s_dashboard_flags_label_only(tmp_path: Path) -> None:
    text = _deploy(meta_extra="  labels:\n    k8s-app: kubernetes-dashboard\n")
    assert len(_run(tmp_path, text)) == 1


def test_k8s_dashboard_silent_on_metrics_scraper_and_ordinary_image(tmp_path: Path) -> None:
    assert _run(tmp_path, _deploy(image="kubernetesui/metrics-scraper:v1.0.8")) == []
    assert _run(tmp_path, _deploy(image="nginx:1.27")) == []


def test_k8s_dashboard_silent_on_comment_mention(tmp_path: Path) -> None:
    text = _deploy(meta_extra="  # k8s-app: kubernetes-dashboard\n") + "        # image: kubernetesui/dashboard\n"
    assert _run(tmp_path, text) == []


def test_k8s_dashboard_pragma_silences(tmp_path: Path) -> None:
    text = _deploy(image="kubernetesui/dashboard:v2.7.0  # security: allow-k8s-dashboard-deployed")
    assert _run(tmp_path, text) == []


def test_k8s_dashboard_not_applicable_without_k8s_feature() -> None:
    assert K8sDashboardDeployedGuard().applies(mkprofile(Path("/tmp"), features={"docker"})) is False
