from __future__ import annotations

from agentsec.guards.k8s_docker_sock_mount import K8sDockerSockMountGuard
from tests.guards._common import *  # noqa: F401,F403


def _k8s_prof(root: Path) -> StackProfile:
    return mkprofile(root, features={"k8s"})


def test_k8s_docker_sock_mount_fires(tmp_path: Path) -> None:
    (tmp_path / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: bad\nspec:\n"
        "  containers:\n  - name: app\n    image: nginx\n"
        "  volumes:\n  - name: docker-sock\n    hostPath:\n      path: /var/run/docker.sock\n",
        encoding="utf-8",
    )
    findings = K8sDockerSockMountGuard().run(tmp_path, _k8s_prof(tmp_path))
    assert len(findings) == 1
    assert findings[0].rule == "k8s-docker-sock-mount/hostpath-docker-sock"
    assert findings[0].severity == "critical"


def test_k8s_docker_sock_mount_passes_other_hostpath(tmp_path: Path) -> None:
    (tmp_path / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: ok\nspec:\n"
        "  containers:\n  - name: app\n    image: nginx\n"
        "  volumes:\n  - name: data\n    hostPath:\n      path: /var/lib/app/data\n",
        encoding="utf-8",
    )
    assert K8sDockerSockMountGuard().run(tmp_path, _k8s_prof(tmp_path)) == []


def test_k8s_docker_sock_mount_pragma_opt_out(tmp_path: Path) -> None:
    (tmp_path / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: allowed\nspec:\n"
        "  containers:\n  - name: app\n    image: nginx\n"
        "  volumes:\n  - name: docker-sock\n    hostPath:\n"
        "      path: /var/run/docker.sock  # security: allow-k8s-docker-sock-mount\n",
        encoding="utf-8",
    )
    assert K8sDockerSockMountGuard().run(tmp_path, _k8s_prof(tmp_path)) == []


def test_k8s_docker_sock_mount_not_applicable_without_k8s_feature() -> None:
    prof = mkprofile(Path("/tmp"), features={"docker"})
    assert K8sDockerSockMountGuard().applies(prof) is False


def _pod_with_hostpath(path: str, extra_mount: str = "") -> str:
    return (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n"
        "  containers:\n  - name: app\n    image: nginx:1.25\n"
        f"{extra_mount}"
        f"  volumes:\n  - name: rt\n    hostPath:\n      path: {path}\n"
    )


def test_k8s_cri_sock_mount_fires_for_each_runtime_socket(tmp_path: Path) -> None:
    for i, sock in enumerate(
        (
            "/var/run/containerd/containerd.sock",
            "/var/run/crio/crio.sock",
            "/var/run/cri-dockerd.sock",
            "/run/containerd/containerd.sock",  # bypass: /run is what /var/run symlinks to
            '"/var/run/crio/crio.sock"',  # bypass: quoted value
        )
    ):
        d = tmp_path / str(i)
        d.mkdir()
        (d / "pod.yaml").write_text(_pod_with_hostpath(sock), encoding="utf-8")
        findings = K8sDockerSockMountGuard().run(d, _k8s_prof(d))
        assert [f.rule for f in findings] == ["k8s-docker-sock-mount/hostpath-cri-socket"], sock
        assert findings[0].severity == "critical"


def test_k8s_cri_sock_mount_ignores_runtime_dir_as_container_mountpath(tmp_path: Path) -> None:
    # FP-bait: /var/run/containerd appears only as the in-container mountPath; the hostPath is benign.
    (tmp_path / "pod.yaml").write_text(
        _pod_with_hostpath(
            "/var/lib/app/data",
            "    volumeMounts:\n    - name: rt\n      mountPath: /var/run/containerd/containerd.sock\n",
        ),
        encoding="utf-8",
    )
    assert K8sDockerSockMountGuard().run(tmp_path, _k8s_prof(tmp_path)) == []


def test_k8s_cri_sock_mount_ignores_non_socket_runtime_path(tmp_path: Path) -> None:
    (tmp_path / "pod.yaml").write_text(
        _pod_with_hostpath("/var/run/containerd"), encoding="utf-8"
    )
    assert K8sDockerSockMountGuard().run(tmp_path, _k8s_prof(tmp_path)) == []


def test_k8s_cri_sock_mount_pragma_opt_out(tmp_path: Path) -> None:
    (tmp_path / "pod.yaml").write_text(
        _pod_with_hostpath(
            "/var/run/crio/crio.sock  # security: allow-k8s-docker-sock-mount"
        ),
        encoding="utf-8",
    )
    assert K8sDockerSockMountGuard().run(tmp_path, _k8s_prof(tmp_path)) == []


def test_k8s_docker_sock_mount_fires_for_run_spelling(tmp_path: Path) -> None:
    for i, sock in enumerate(("/run/docker.sock", "/var/run/docker.sock", '"/run/docker.sock"')):
        d = tmp_path / str(i)
        d.mkdir()
        (d / "pod.yaml").write_text(_pod_with_hostpath(sock), encoding="utf-8")
        findings = K8sDockerSockMountGuard().run(d, _k8s_prof(d))
        assert [f.rule for f in findings] == ["k8s-docker-sock-mount/hostpath-docker-sock"], sock
