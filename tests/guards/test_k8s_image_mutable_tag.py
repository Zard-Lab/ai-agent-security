from __future__ import annotations

from agentsec.guards.k8s_image_mutable_tag import K8sImageMutableTagGuard
from tests.guards._common import *  # noqa: F401,F403


def _k8s_prof(root: Path) -> StackProfile:
    return mkprofile(root, features={"k8s"})


def _run(tmp_path: Path, *images: str) -> list:
    containers = "".join(f"  - name: c{i}\n    image: {img}\n" for i, img in enumerate(images))
    (tmp_path / "pod.yaml").write_text(
        f"apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n{containers}",
        encoding="utf-8",
    )
    return K8sImageMutableTagGuard().run(tmp_path, _k8s_prof(tmp_path))


def test_k8s_image_no_tag_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, "nginx")
    assert [f.rule for f in findings] == ["k8s-image-mutable-tag/no-tag"]
    assert findings[0].severity == "medium"


def test_k8s_image_latest_fires_including_case_and_quotes(tmp_path: Path) -> None:
    for i, img in enumerate(("nginx:latest", "'nginx:LATEST'", '"reg.io/team/app:latest"')):
        d = tmp_path / str(i)
        d.mkdir()
        findings = _run(d, img)
        assert [f.rule for f in findings] == ["k8s-image-mutable-tag/latest-tag"], img


def test_k8s_image_registry_port_without_tag_fires(tmp_path: Path) -> None:
    # Bypass: the `:5000` is a registry port, not a tag, so this image is untagged.
    findings = _run(tmp_path, "registry:5000/team/app")
    assert [f.rule for f in findings] == ["k8s-image-mutable-tag/no-tag"]


def test_k8s_image_pinned_forms_stay_silent(tmp_path: Path) -> None:
    sha = "sha256:" + "a" * 64
    assert _run(
        tmp_path,
        "nginx:1.25.3",
        f"nginx@{sha}",
        f"nginx:1.25@{sha}",
        "registry:5000/team/app:1.2",
        "{{ .Values.image }}",
        '"{{ .Values.image.repository }}:{{ .Values.image.tag }}"',
        "${IMAGE}",
    ) == []


def test_k8s_image_both_rules_one_finding_each_per_document(tmp_path: Path) -> None:
    findings = _run(tmp_path, "a", "b", "c:latest", "d:latest")
    assert sorted(f.rule for f in findings) == [
        "k8s-image-mutable-tag/latest-tag",
        "k8s-image-mutable-tag/no-tag",
    ]


def test_k8s_image_ignores_non_pod_documents(tmp_path: Path) -> None:
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  web:\n    image: nginx\n", encoding="utf-8"
    )
    (tmp_path / "cm.yaml").write_text(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  image: nginx\n",
        encoding="utf-8",
    )
    assert K8sImageMutableTagGuard().run(tmp_path, _k8s_prof(tmp_path)) == []


def test_k8s_image_pragma_opt_out(tmp_path: Path) -> None:
    assert _run(tmp_path, "nginx  # security: allow-k8s-image-mutable-tag") == []


def test_k8s_image_not_applicable_without_k8s_feature() -> None:
    prof = mkprofile(Path("/tmp"), features={"docker"})
    assert K8sImageMutableTagGuard().applies(prof) is False


def test_k8s_image_bare_name_silent_when_skaffold_supplies_it(tmp_path: Path) -> None:
    (tmp_path / "skaffold.yaml").write_text("build:\n  artifacts:\n  - image: adservice\n", encoding="utf-8")
    assert _run(tmp_path, "adservice") == []
    # a registry-qualified untagged image is still a real finding
    assert [f.rule for f in _run(tmp_path, "registry.example/app")] == ["k8s-image-mutable-tag/no-tag"]


def test_k8s_image_bare_name_silent_with_kustomize_images(tmp_path: Path) -> None:
    (tmp_path / "kustomization.yaml").write_text("images:\n- name: adservice\n  newTag: v1\n", encoding="utf-8")
    assert _run(tmp_path, "adservice") == []


def test_k8s_image_bare_name_still_fires_without_templating_tool(tmp_path: Path) -> None:
    (tmp_path / "kustomization.yaml").write_text("resources:\n- pod.yaml\n", encoding="utf-8")
    assert [f.rule for f in _run(tmp_path, "nginx")] == ["k8s-image-mutable-tag/no-tag"]


def test_k8s_image_unlisted_bare_name_fires_when_skaffold_lists_others(tmp_path: Path) -> None:
    (tmp_path / "skaffold.yaml").write_text("build:\n  artifacts:\n  - image: adservice\n", encoding="utf-8")
    assert _run(tmp_path, "adservice") == []
    assert [f.rule for f in _run(tmp_path, "nginx")] == ["k8s-image-mutable-tag/no-tag"]


def test_k8s_image_unlisted_bare_name_fires_when_kustomize_lists_others(tmp_path: Path) -> None:
    (tmp_path / "kustomization.yaml").write_text("images:\n- name: adservice\n  newTag: v1\n", encoding="utf-8")
    assert [f.rule for f in _run(tmp_path, "nginx")] == ["k8s-image-mutable-tag/no-tag"]


def test_k8s_image_kustomize_flow_style_names_are_honoured(tmp_path: Path) -> None:
    (tmp_path / "kustomization.yaml").write_text("images: [{name: adservice, newTag: v1}]\n", encoding="utf-8")
    assert _run(tmp_path, "adservice") == []
    assert len(_run(tmp_path, "nginx")) == 1


def test_k8s_image_empty_kustomize_images_does_not_suppress(tmp_path: Path) -> None:
    for body in ("images: []\n", "images:\nresources:\n- pod.yaml\n"):
        (tmp_path / "kustomization.yaml").write_text(body, encoding="utf-8")
        assert [f.rule for f in _run(tmp_path, "nginx")] == ["k8s-image-mutable-tag/no-tag"]


def test_k8s_image_kustomize_name_outside_images_block_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "kustomization.yaml").write_text(
        "images:\n- name: other\nconfigMapGenerator:\n- name: nginx\n", encoding="utf-8"
    )
    assert len(_run(tmp_path, "nginx")) == 1


def test_k8s_image_kustomize_entry_without_a_pin_does_not_suppress(tmp_path: Path) -> None:
    # A `newName` (registry mirror) or a bare `name` entry substitutes no tag, so the rendered image
    # is still untagged; only an entry that sets `newTag` or `digest` vouches for the name.
    for entry in (
        "- name: nginx\n  newName: registry.example/nginx\n",
        "- name: nginx\n",
        "- name: nginx\n  newTag: latest\n",
    ):
        (tmp_path / "kustomization.yaml").write_text(f"images:\n{entry}", encoding="utf-8")
        assert [f.rule for f in _run(tmp_path, "nginx")] == ["k8s-image-mutable-tag/no-tag"], entry
    (tmp_path / "kustomization.yaml").write_text("images: [{name: nginx, newName: reg.io/nginx}]\n", encoding="utf-8")
    assert len(_run(tmp_path, "nginx")) == 1


def test_k8s_image_kustomize_entry_with_a_pin_suppresses(tmp_path: Path) -> None:
    for body in (
        "images:\n- name: nginx\n  newName: registry.example/nginx\n  newTag: \"1.27\"\n",
        "images:\n  - name: nginx\n    digest: sha256:0123456789abcdef\n",
        "images: [{name: reg.io/app, newName: mirror.io/app, newTag: v1}, {name: other}]\n",
    ):
        (tmp_path / "kustomization.yaml").write_text(body, encoding="utf-8")
        ref = "reg.io/app" if "reg.io" in body else "nginx"
        assert _run(tmp_path, ref) == [], body
