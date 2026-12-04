"""Guard: a Kubernetes container env var with a credential-shaped name and a literal value (§6c).

    containers:
      - name: app
        env:
          - name: DB_PASSWORD
            value: hunter2          # literal secret in the manifest, not a secretKeyRef

A container `env[]` entry whose NAME follows a credential convention (`PASSWORD`, `TOKEN`,
`SECRET`, `API_KEY`, `PRIVATE_KEY`, ...) and whose `value:` is a non-empty literal ships the
secret in the manifest: it is readable by anyone with `get` on the Pod/Deployment, lands in
git history and in `kubectl describe`, and is visible in `/proc/<pid>/environ`. The supported
pattern is `valueFrom: secretKeyRef` (or a mounted Secret file). CWE-798, OWASP:A02.

Mined from kube-linter's `env-var-secret` check. Its own name regex is only `secret`, which is
too narrow, so this guard reuses the credential-name vocabulary and exemption logic of the
compose sibling `compose_credential_env_literal.py`, the Kubernetes counterpart of that guard.

Fires HIGH per offending `env[]` entry in a Pod-shaped workload document (Pod, Deployment,
StatefulSet, DaemonSet, Job, CronJob, ReplicaSet). Silent for: `valueFrom:` entries, an empty
value, a reference (`$(VAR)`, `${VAR}`, a Helm `{{ ... }}` expression), an obvious placeholder
(`changeme`, `CHANGE_ME`, `<token>`, `your-...`), an absolute file path (`/etc/credentials/key.json`), a
substitution marker (`GOOGLE_API_KEY_VAL`, `..._PLACEHOLDER`), flag/quantity values, a userinfo-free URL, and
names that are references or locations rather than secrets (`SECRET_NAME`, `PASSWORD_FILE`,
`TOKEN_PATH`, `..._SECRET_REF`).

Suppress an audited case with `# security: allow-k8s-credential-env-literal` in the document.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_manifest_documents

from .base import CanaryPlant, Guard, iter_files, pragma_present, read, rel, strip_hash_comments
from .compose_credential_env_literal import (
    _is_exempt_key,
    _is_literal_credential_value,
    _is_quantity_knob,
    _matches_credential_pattern,
)

_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-credential-env-literal")
_STANDARDS = ["OWASP:A02", "CWE-798", "CIS:Kubernetes"]

# A name that merely POINTS at a secret, or at where one lives, is not itself a secret.
_REFERENCE_SUFFIXES = (
    "_NAME", "_REF", "_PATH", "_DIR", "_NAMESPACE", "_KEY_NAME", "_SECRETNAME", "_ENABLED", "_ID_FILE",
)
_PLACEHOLDER = re.compile(
    r"^(?:<[^>]*>|\[[^\]]*\]|x{3,}|\*{3,}|\.{3,}|(?:change|replace|your|insert|todo|fixme|dummy|example)"
    r"[-_ ]?(?:me|this|here|value|it|password|secret|token|key)?.*|.*(?:changeme|change_me|change-me).*)$",
    re.IGNORECASE,
)
_K8S_VAR_REF = re.compile(r"\$\([A-Za-z_][A-Za-z0-9_]*\)|\$\{[^}]*\}|\{\{.*\}\}")
# A value that is an absolute file path (two or more segments, no spaces) points at a mounted file
# (`GOOGLE_APPLICATION_CREDENTIALS=/etc/credentials/key.json`, `VAULT_TOKEN=/var/run/vault/token`);
# the secret itself is in the file, not the manifest.
_SECRET_FILE_PATH = re.compile(r"^/(?:[\w.-]+/)+[\w.-]+$")
# A templating marker is not a secret: an UPPER_SNAKE token ending in a substitution suffix
# (`GOOGLE_API_KEY_VAL`, a skaffold/kustomize placeholder). Any other bare word or phrase
# (`correct-horse-battery`, `SUPER_SECRET_ADMIN`) is a plausible human-chosen secret and still fires.
_IDENTIFIER_VALUE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:VAL|VALUE|PLACEHOLDER)$")

_ENV_KEY = re.compile(r"^(?P<indent>\s*)env\s*:\s*$")
_ITEM_NAME = re.compile(r"^(?P<indent>\s*)-\s*name\s*:\s*(?P<val>.+?)\s*$")
_VALUE_LINE = re.compile(r"^\s*value\s*:\s*(?P<val>.*?)\s*$")
_FLOW_ITEM = re.compile(
    # Each group runs greedily up to a character it cannot contain (`,` / `}`), so there is no lazy gap
    # to backtrack over; `_unquote` strips the surrounding blanks.
    r"^\s*-\s*\{\s*name\s*:\s*(?P<name>[^,}]+),\s*value\s*:\s*(?P<val>[^}]*)\}\s*$"
)


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        return s[1:-1].strip()
    return s


def _offending(name: str, value: str) -> bool:
    key_upper = name.strip().upper()
    if not _matches_credential_pattern(key_upper) or _is_exempt_key(key_upper):
        return False
    if key_upper.endswith(_REFERENCE_SUFFIXES):
        return False
    if _is_quantity_knob(key_upper, value):
        return False
    if not value or _K8S_VAR_REF.search(value) or _PLACEHOLDER.match(value):
        return False
    if _SECRET_FILE_PATH.match(value) or _IDENTIFIER_VALUE.match(value):
        return False
    return _is_literal_credential_value(value)


def _env_findings(lines: list[str]) -> list[tuple[int, str]]:
    """(line index, env name) for each offending literal entry in the `env:` blocks of `lines`."""
    hits: list[tuple[int, str]] = []
    i, n = 0, len(lines)
    while i < n:
        m = _ENV_KEY.match(lines[i])
        i += 1
        if not m:
            continue
        env_indent = len(m.group("indent"))
        entries: list[list[int]] = []
        while i < n:
            ln = lines[i]
            if not ln.strip():
                i += 1
                continue
            indent = len(ln) - len(ln.lstrip())
            if ln.lstrip().startswith("-") and indent >= env_indent:
                entries.append([i])
            elif indent > env_indent and entries:
                entries[-1].append(i)
            else:
                break
            i += 1
        for idxs in entries:
            first = lines[idxs[0]]
            fm = _FLOW_ITEM.match(first)
            if fm:
                if _offending(_unquote(fm.group("name")), _unquote(fm.group("val"))):
                    hits.append((idxs[0], _unquote(fm.group("name"))))
                continue
            nm = _ITEM_NAME.match(first)
            name = _unquote(nm.group("val")) if nm else None
            value: str | None = None
            from_ref = False
            for j in idxs:
                if name is None:
                    sub = re.match(r"^\s*name\s*:\s*(?P<val>.+?)\s*$", lines[j])
                    if sub:
                        name = _unquote(sub.group("val"))
                vm = _VALUE_LINE.match(lines[j]) if not lines[j].lstrip().startswith("- name") else None
                if vm and value is None:
                    value = _unquote(vm.group("val"))
                if lines[j].strip().startswith("valueFrom"):
                    from_ref = True
            if name and value is not None and not from_ref and _offending(name, value):
                hits.append((idxs[0], name))
    return hits


class K8sCredentialEnvLiteralGuard(Guard):
    id = "k8s-credential-env-literal"
    title = "Kubernetes container env var with a credential-shaped name holds a literal value"
    area = "Kubernetes"
    attack_stage = "credentials"

    # k8s-credential-env.yaml: a Deployment container env DB_PASSWORD with a literal value ->
    # k8s-credential-env-literal/literal-credential (HIGH).
    # Must NOT contain: valueFrom, allow-k8s-credential-env-literal pragma.
    canary_plant = CanaryPlant(
        files={
            "k8s-credential-env.yaml": (
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "metadata:\n"
                "  name: canary-env\n"
                "spec:\n"
                "  template:\n"
                "    spec:\n"
                "      containers:\n"
                "        - name: app\n"
                "          image: alpine:3\n"
                "          env:\n"
                "            - name: DB_PASSWORD\n"
                "              value: hunter2hunter2\n"
            ),
        },
        expects=frozenset({"k8s-credential-env-literal/literal-credential"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:  # noqa: ARG002
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            text = read(f)
            cursor = 0
            for doc in k8s_manifest_documents(text):
                pos = text.find(doc, cursor)
                base_line = text.count("\n", 0, pos) + 1 if pos >= 0 else 1
                if pos >= 0:
                    cursor = pos + len(doc)
                if pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                lines = strip_hash_comments(doc).splitlines()
                for idx, name in _env_findings(lines):
                    out.append(Finding(
                        check_id=self.id,
                        severity="high",
                        title=self.title,
                        location=f"{rel(root, f)}:{base_line + idx}",
                        message=(
                            f"Container env var '{name}' has a credential-shaped name and a "
                            "literal `value:`. The secret is stored in the manifest, readable by "
                            "anyone who can get the workload, and persisted in git history."
                        ),
                        remediation=(
                            f"Create a Secret and reference it: `valueFrom: secretKeyRef: "
                            f"{{name: <secret>, key: <key>}}` for '{name}', or mount the Secret "
                            "as a file. Suppress an audited case with "
                            "`# security: allow-k8s-credential-env-literal` in the document."
                        ),
                        rule="k8s-credential-env-literal/literal-credential",
                        standards=list(_STANDARDS),
                    ))
        return out
