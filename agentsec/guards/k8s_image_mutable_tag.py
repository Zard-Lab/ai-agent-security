"""Guard: a Kubernetes container image has no tag, or is pinned to `:latest` (§6c).

An image reference with no tag resolves to `:latest`, and `:latest` is a moving pointer: the same
manifest can pull different code on each node or restart, an upstream (or compromised) push changes
what runs without any change in the repo, and a rollback cannot reproduce the old bits. Mined from
Kyverno's `disallow-latest-tag` ("An image tag is required"). `docker-latest-base-tag` covers
Dockerfile `FROM` and `compose-image-digest-missing` covers compose; no guard read K8s `image:`.

Fires MEDIUM once per Pod-shaped K8s workload document per rule: `no-tag` for an untagged image,
`latest-tag` for `:latest`. A digest (`@sha256:...`), a registry host with a port
(`registry:5000/app:1.2`), and templated values (`{{ .Values.image }}`, `${IMAGE}`) stay silent. An
untagged name is also silent when a skaffold `build.artifacts[].image` lists exactly that name, or a
kustomize `images[]` entry names it and pins it with `newTag` or `digest`: the tool substitutes the
real reference at render time. A `newName`-only entry pins nothing, so that name still fires.

    containers:
    - name: app
      image: registry.example/app  # security: allow-k8s-image-mutable-tag
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_manifest_documents

from .base import (
    CanaryPlant,
    Guard,
    iter_files,
    iter_files_named,
    pragma_present,
    read,
    rel,
    strip_hash_comments,
)

# `image: ref` on its own line or as a list first key. An `image:` key with an empty inline value
# (a nested mapping such as an image volume's `reference:`) has no `ref` and never matches.
_IMAGE_LINE = re.compile(r"""^\s*(?:-\s*)?image:\s*['"]?(?P<ref>[^'"#\s]+)['"]?\s*$""")
_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-image-mutable-tag")


_SKAFFOLD_IMAGE = re.compile(r"""^\s*-?\s*image\s*:\s*['"]?(?P<n>[^'"#\s]+)""")
_KUSTOMIZE_IMAGES_KEY = re.compile(r"^images\s*:(?P<rest>.*)$")
_KUSTOMIZE_ITEM_START = re.compile(r"(?m)^[ \t]*-(?=\s|$)|\{")
_KUSTOMIZE_FIELD = re.compile(r"""\b(?P<k>name|newTag|digest)\s*:\s*['"]?(?P<v>[^'"#\s,}]+)""")


def _kustomize_image_names(text: str) -> set[str]:
    """`name:` values of the top-level `images:` block (block or flow style) whose entry pins the
    image with `newTag` (other than `latest`) or `digest`. An entry with only `newName`, or no
    change at all, still renders an untagged image, so it is not listed; an empty key lists none."""
    block: list[str] = []
    in_block = False
    for line in strip_hash_comments(text).splitlines():
        m = _KUSTOMIZE_IMAGES_KEY.match(line)
        if m:
            in_block = True
            block.append(m.group("rest"))
            continue
        if in_block:
            if line.strip() and not line[0].isspace() and not line.startswith("-"):
                in_block = False
                continue
            block.append(line)
    body = "\n".join(block)
    starts = [m.start() for m in _KUSTOMIZE_ITEM_START.finditer(body)] + [len(body)]
    names: set[str] = set()
    for a, b in zip(starts, starts[1:], strict=False):
        fields: dict[str, str] = {}
        for f in _KUSTOMIZE_FIELD.finditer(body[a:b]):
            fields.setdefault(f.group("k"), f.group("v"))
        pinned = "digest" in fields or fields.get("newTag", "latest").lower() != "latest"
        if "name" in fields and pinned:
            names.add(fields["name"])
    return names


def _externally_set_images(root: Path) -> set[str]:
    """Bare image names a skaffold config (`build.artifacts[].image`) or a kustomization
    (`images[].name`) substitutes at render time, so `image: adservice` there is not a mutable tag.

    Scoped to the listed names only: a tool that lists `adservice` says nothing about `nginx`."""
    names: set[str] = set()
    for f in iter_files_named(root, "skaffold.yaml", "skaffold.yml"):
        for line in strip_hash_comments(read(f)).splitlines():
            m = _SKAFFOLD_IMAGE.match(line)
            if m:
                names.add(m.group("n"))
    for k in iter_files_named(root, "kustomization.yaml", "kustomization.yml"):
        names |= _kustomize_image_names(read(k))
    return names


def _classify(ref: str) -> str | None:
    """`"no-tag"` / `"latest-tag"` for a mutable image ref, else None (pinned, digest, templated)."""
    if "{{" in ref or "$" in ref or "{%" in ref:
        return None  # templated: the real value is not in this file
    if "@" in ref:
        return None  # digest-pinned (sha256:...) — the strongest form
    # Only the final path segment can carry a tag; a registry `host:port/` colon is not a tag.
    last_segment = ref.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return "no-tag"
    tag = last_segment.rsplit(":", 1)[-1]
    return "latest-tag" if tag.lower() == "latest" else None


_RULES: dict[str, tuple[str, str]] = {
    "no-tag": (
        "Container image has no tag",
        "has no tag, so it resolves to the moving `:latest`",
    ),
    "latest-tag": (
        "Container image uses the :latest tag",
        "uses the moving `:latest` tag",
    ),
}


class K8sImageMutableTagGuard(Guard):
    id = "k8s-image-mutable-tag"
    title = "Kubernetes container image has no tag or uses :latest"
    area = "Kubernetes"

    # k8s-image-mutable-tag.yaml: one untagged image (no-tag) and one :latest image (latest-tag).
    canary_plant = CanaryPlant(
        files={
            "k8s-image-mutable-tag.yaml": (
                "apiVersion: v1\n"
                "kind: Pod\n"
                "metadata:\n"
                "  name: canary-image-mutable-tag\n"
                "spec:\n"
                "  containers:\n"
                "  - name: untagged\n"
                "    image: registry.example/canary-untagged\n"
                "  - name: latest\n"
                "    image: registry.example/canary-latest:latest\n"
            ),
        },
        expects=frozenset({
            "k8s-image-mutable-tag/no-tag",
            "k8s-image-mutable-tag/latest-tag",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        external_images = _externally_set_images(root)
        for f in iter_files(root, (".yaml", ".yml")):
            for doc in k8s_manifest_documents(read(f)):
                found: dict[str, list[str]] = {}
                for line in strip_hash_comments(doc).splitlines():
                    m = _IMAGE_LINE.match(line)
                    if not m:
                        continue
                    ref = m.group("ref")
                    kind = _classify(ref)
                    if kind == "no-tag" and ref in external_images:
                        continue  # skaffold/kustomize placeholder name, resolved at render time
                    if kind is not None:
                        found.setdefault(kind, []).append(m.group("ref"))
                if not found:
                    continue
                if pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                for kind in ("no-tag", "latest-tag"):
                    refs = found.get(kind)
                    if not refs:
                        continue
                    title, what = _RULES[kind]
                    shown = ", ".join(f"`{r}`" for r in refs[:3])
                    out.append(
                        Finding(
                            check_id=self.id,
                            severity="medium",
                            title=title,
                            location=f"{rel(root, f)}",
                            message=(
                                f"Image {shown} {what}: the same manifest can pull different code "
                                "on each node or restart, and a rollback cannot reproduce the old "
                                "bits."
                            ),
                            remediation=(
                                "Pin the image to a specific version tag, ideally a digest "
                                "(`image: repo/app:1.4.2@sha256:...`). Suppress a reviewed case "
                                "with `# security: allow-k8s-image-mutable-tag`."
                            ),
                            rule=f"k8s-image-mutable-tag/{kind}",
                            standards=["OWASP:A06", "CWE-1104", "CIS:Kubernetes"],
                        )
                    )
        return out
