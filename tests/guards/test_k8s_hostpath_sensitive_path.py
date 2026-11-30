from __future__ import annotations

from agentsec.guards.k8s_hostpath_sensitive_path import K8sHostpathSensitivePathGuard
from tests.guards._common import *  # noqa: F401,F403


def _k8s_prof(root: Path) -> StackProfile:
    return mkprofile(root, features={"k8s"})


def _pod(volumes: str) -> str:
    return (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n"
        "  containers:\n  - name: app\n    image: nginx:1.25\n"
        f"  volumes:\n{volumes}"
    )


def _hp(path: str) -> str:
    return f"  - name: v\n    hostPath:\n      path: {path}\n"


def _run(tmp_path: Path, manifest: str) -> list:
    (tmp_path / "pod.yaml").write_text(manifest, encoding="utf-8")
    return K8sHostpathSensitivePathGuard().run(tmp_path, _k8s_prof(tmp_path))


def test_sensitive_hostpath_fires_for_each_path(tmp_path: Path) -> None:
    expected = {
        "/": "root-filesystem",
        "/etc": "etc",
        "/proc": "proc",
        "/sys": "sys",
        "/root": "root-home",
        "/var/lib/kubelet": "kubelet",
        "/var/run": "var-run",
    }
    for i, (path, slug) in enumerate(expected.items()):
        d = tmp_path / str(i)
        d.mkdir()
        findings = _run(d, _pod(_hp(path)))
        assert [f.rule for f in findings] == [f"k8s-hostpath-sensitive-path/{slug}"], path
        assert findings[0].severity == "high"


def test_sensitive_hostpath_fires_regardless_of_readonly(tmp_path: Path) -> None:
    # The mount is readOnly: the writable-mount guard is silent, this guard must still fire.
    manifest = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n"
        "  containers:\n  - name: app\n    image: nginx:1.25\n"
        "    volumeMounts:\n    - name: v\n      mountPath: /h\n      readOnly: true\n"
        "  volumes:\n" + _hp("/etc")
    )
    assert len(_run(tmp_path, manifest)) == 1


def test_sensitive_hostpath_bypass_forms_fire(tmp_path: Path) -> None:
    for i, volumes in enumerate(
        (
            _hp("/etc/"),  # trailing slash
            _hp("'/etc'"),  # quoted
            "  - name: v\n    hostPath: {path: /etc, type: Directory}\n",  # flow mapping
            "  - hostPath:\n      path: /etc\n    name: v\n",  # hostPath as list first key
        )
    ):
        d = tmp_path / str(i)
        d.mkdir()
        assert len(_run(d, _pod(volumes))) == 1, volumes


def test_benign_hostpaths_stay_silent(tmp_path: Path) -> None:
    volumes = "".join(
        _hp(p)
        for p in (
            "/var/log",
            "/data/app",
            "/etc/ssl/certs",
            "/sys/fs/cgroup",
            "/var/lib/kubelet/pods",
            "/var/lib/app",
            "/rootless",
            "/var/run/docker.sock",  # k8s-docker-sock-mount's concern, not this guard's
            "/var/run/containerd/containerd.sock",
        )
    )
    assert _run(tmp_path, _pod(volumes)) == []


def test_sensitive_path_outside_hostpath_stays_silent(tmp_path: Path) -> None:
    # `path: /etc` as an HTTP probe path or a configMap item path is not a hostPath volume.
    manifest = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n"
        "  containers:\n  - name: app\n    image: nginx:1.25\n"
        "    livenessProbe:\n      httpGet:\n        path: /etc\n        port: 80\n"
    )
    assert _run(tmp_path, manifest) == []


def test_sensitive_hostpath_pragma_opt_out(tmp_path: Path) -> None:
    manifest = _pod(
        "  - name: v\n    hostPath:\n      path: /etc  # security: allow-k8s-hostpath-sensitive-path\n"
    )
    assert _run(tmp_path, manifest) == []


def test_sensitive_hostpath_not_applicable_without_k8s_feature() -> None:
    prof = mkprofile(Path("/tmp"), features={"docker"})
    assert K8sHostpathSensitivePathGuard().applies(prof) is False
