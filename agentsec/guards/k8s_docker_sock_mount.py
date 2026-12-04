"""Guard: a Kubernetes workload manifest mounts the Docker socket (§6c).

A `hostPath` volume pointing at the Docker daemon's unix socket gives the container the same privileges as
the node's Docker daemon — full control over every container on the node, and typically root on the
node itself (the classic "Docker socket = root" escalation, adapted here to the Kubernetes hostPath
volume shape). Sourced from kubesec's `DockerSock` rule (`pkg/rules/dockerSock.go`), verified
against the real Go source.

Fires CRITICAL once per K8s workload manifest document containing a `hostPath.path` referencing
the Docker socket under `/var/run` or `/run` (rule `hostpath-docker-sock`), and once more for the
other container-runtime sockets (containerd, CRI-O, cri-dockerd; rule `hostpath-cri-socket`). See
`agentsec/k8s.py`'s module docstring for the document-scoped precision tradeoff.

    volumes:
    - name: docker-sock
      hostPath:
        path: <docker socket>  # security: allow-k8s-docker-sock-mount
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_manifest_documents

from .base import CanaryPlant, Guard, iter_files, pragma_present, read, rel, strip_hash_comments

_DOCKER_SOCK_PATH = re.compile(
    r"""^\s*path:\s*['"]?(?:/var)?/run/docker\.sock['"]?\s*$""", re.IGNORECASE
)
# The container-runtime sockets other than Docker's: containerd, CRI-O and cri-dockerd. Same
# node-takeover impact as docker.sock (the runtime API manages every container on the node). Mined
# from Kyverno's `disallow-cri-sock-mount` forbidden-socket list. `/run` is the real directory
# `/var/run` symlinks to, so both spellings are the same host socket. Only the `path:` value line
# matches, so `/var/run/containerd` used as a container `mountPath:` stays silent.
_CRI_SOCK_PATH = re.compile(
    r"""^\s*path:\s*['"]?(?:/var)?/run/(?:containerd/containerd|crio/crio|cri-dockerd)\.sock['"]?\s*$""",
    re.IGNORECASE,
)
_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-docker-sock-mount")


class K8sDockerSockMountGuard(Guard):
    id = "k8s-docker-sock-mount"
    title = "Kubernetes workload mounts the Docker socket"
    area = "Kubernetes"
    attack_stage = "blast_radius"

    # Canary plant: EXPECTS-ONLY — no `files`. The violation is planted in the canary's shared
    # `k8s-deployment.yaml`, which several guards trip at once, so the file stays in `canary.py`'s
    # base owned by no guard. The ownership rule this follows is documented on `xxe_safe.py`.
    # k8s-deployment.yaml: hostPath volume path: /var/run/docker.sock -> hostpath-docker-sock.
    # k8s-cri-sock.yaml (own plant): hostPath path: /var/run/containerd/containerd.sock ->
    # hostpath-cri-socket.
    canary_plant = CanaryPlant(
        files={
            "k8s-cri-sock.yaml": (
                "apiVersion: v1\n"
                "kind: Pod\n"
                "metadata:\n"
                "  name: canary-cri-sock\n"
                "spec:\n"
                "  containers:\n"
                "  - name: app\n"
                "    image: canary-app:1.0\n"
                "  volumes:\n"
                "  - name: cri\n"
                "    hostPath:\n"
                "      path: /var/run/containerd/containerd.sock\n"
            ),
        },
        expects=frozenset({
            "k8s-docker-sock-mount/hostpath-docker-sock",
            "k8s-docker-sock-mount/hostpath-cri-socket",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            for doc in k8s_manifest_documents(read(f)):
                lines = strip_hash_comments(doc).splitlines()
                has_docker = any(_DOCKER_SOCK_PATH.match(line) for line in lines)
                has_cri = any(_CRI_SOCK_PATH.match(line) for line in lines)
                if not (has_docker or has_cri):
                    continue
                if pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                if has_docker:
                    out.append(
                        Finding(
                            check_id=self.id,
                            severity="critical",
                            title="Workload mounts the Docker socket",
                            location=f"{rel(root, f)}",
                            message=(
                                "A `hostPath` volume mounts `/var/run/docker.sock` into the "
                                "container — that gives it the same control as the node's Docker "
                                "daemon: full access to every container on the node and, in "
                                "practice, root on the node itself."
                            ),
                            remediation=(
                                "Remove the docker.sock hostPath mount. If the workload genuinely "
                                "needs to manage containers/images, use a scoped API (e.g. a "
                                "sidecar with a narrow RBAC-bound service account) instead of the "
                                "raw socket. Suppress a reviewed, intentional case with "
                                "`# security: allow-k8s-docker-sock-mount`."
                            ),
                            rule="k8s-docker-sock-mount/hostpath-docker-sock",
                            standards=["OWASP:A05", "CIS:Kubernetes"],
                        )
                    )
                if has_cri:
                    out.append(
                        Finding(
                            check_id=self.id,
                            severity="critical",
                            title="Workload mounts a container-runtime socket",
                            location=f"{rel(root, f)}",
                            message=(
                                "A `hostPath` volume mounts the node's containerd, CRI-O or "
                                "cri-dockerd socket into the container — the runtime API manages "
                                "every container on the node, so access to it is, in practice, "
                                "root on the node."
                            ),
                            remediation=(
                                "Remove the container-runtime socket hostPath mount. If the "
                                "workload genuinely needs to manage containers/images, use a "
                                "scoped API instead of the raw socket. Suppress a reviewed, "
                                "intentional case with `# security: allow-k8s-docker-sock-mount`."
                            ),
                            rule="k8s-docker-sock-mount/hostpath-cri-socket",
                            standards=["OWASP:A05", "CIS:Kubernetes"],
                        )
                    )
        return out
