"""Guard: a LiteLLM proxy config YAML commits a literal credential or sends traffic over
cleartext HTTP to a remote host (checklist §4, new item; mined from SecureAI-Scan's LiteLLM
config scanner, rules LLC001/LLC002).

A LiteLLM proxy is configured by one YAML file (`config.yaml`, `litellm_config.yaml`, ...) whose
top-level `model_list` holds one entry per deployment, each with a `litellm_params` block, plus
optional `general_settings` / `environment_variables` / `credential_list` blocks. The config is
checked in next to the compose file, so a literal secret in it is a committed credential.

Two checks:

  1. **`hardcoded-credential`** (HIGH; MEDIUM under a test/example path): inside a
     `litellm_params`, `general_settings`, `environment_variables` or `credential_values` block, a
     key named `api_key`, `master_key`, `salt_key`, or ending `_api_key`/`_key`/`_token`, holds a
     literal value. The proxy's own reference syntax (`os.environ/NAME`, and the secret-manager
     prefixes `aws_secret_manager/`, `azure_key_vault/`, `google_secret_manager/`,
     `hashicorp_vault/`), `${VAR}`/`$VAR`/`{{ }}`/`<...>` templating, obvious placeholders
     (`your-...`, `changeme`, `fake-key`, `xxx`, ...), and short values (under 12 characters, such
     as the documentation's `sk-1234`) do not fire. This is the YAML twin of
     `hardcoded-llm-provider-key`, which only reads `.py`/`.go` and only matches provider
     prefixes, so `master_key: <random token>` in a proxy YAML was invisible to it.
  2. **`cleartext-api-base`** (MEDIUM): an `api_base` under `litellm_params` that is `http://` to a
     host that is not loopback, a private or internal address, a `.local`/`.internal`/`.svc` name or
     a single-label service name (`http://ollama:11434` in a compose network is ordinary). The
     provider key travels in the request headers, so a cleartext hop to a public host exposes
     both prompts and key.

A file is a LiteLLM proxy config only when it is `.yaml`/`.yml`, has a column-0 `model_list:` key
AND a `litellm_params:` key; the structural gate keeps the key-name rule off every other YAML file.
The scan is line based and indentation aware (the repo ships with no YAML dependency): it handles
block mappings and `- ` list items, not flow-style `{api_key: ...}` mappings or anchors.

Suppress an audited case with:

    # security: allow-litellm-proxy-config
"""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .base import (
    CanaryPlant,
    Guard,
    comment_view,
    is_nonproduct_path,
    iter_files,
    pragma_present,
    read,
    rel,
)

_PRAGMA = "security: allow-litellm-proxy-config"
_STANDARDS_CRED = ["OWASP:A02", "CWE-798", "OWASP-LLM:LLM06"]
_STANDARDS_HTTP = ["OWASP:A02", "CWE-319", "OWASP-LLM:LLM06"]

_MODEL_LIST_RE = re.compile(r"^model_list\s*:", re.MULTILINE)
_LITELLM_PARAMS_RE = re.compile(r"^[ \t]*(?:-[ \t]+)?litellm_params\s*:", re.MULTILINE)
_KEY_LINE_RE = re.compile(r"^(?P<indent>[ \t]*)(?P<dash>-[ \t]+)?(?P<key>[A-Za-z_][\w.-]*)[ \t]*:(?P<val>.*)$")

# Blocks whose scalar children are credentials or endpoints.
_SECRET_SCOPES = frozenset({"litellm_params", "general_settings", "environment_variables", "credential_values"})
_CREDENTIAL_KEY_RE = re.compile(r"^(?:api_key|master_key|salt_key)$|(?:_api_key|_key|_token)$", re.IGNORECASE)
# A key that merely NAMES a key (a file path, an id, a bool/numeric knob) is not a secret value.
_NOT_A_SECRET_KEY_RE = re.compile(r"(?:^|_)(?:key_name|key_file|key_path|key_id|keyfile|token_url|token_file)$", re.IGNORECASE)

_REFERENCE_PREFIXES = (
    "os.environ/", "os.getenv", "aws_secret_manager/", "azure_key_vault/",
    "google_secret_manager/", "hashicorp_vault/", "${", "$", "{{", "<", "env.", "secrets.",
)
# Long placeholder words match anywhere; short ones only as a whole token, so a random value that
# happens to contain `put`/`demo` is not mistaken for a placeholder.
_PLACEHOLDER_LONG_RE = re.compile(
    r"placeholder|replace|insert|example|sample|changeme|change-me|change_me|dummy|redacted|todo|fixme",
    re.IGNORECASE,
)
_PLACEHOLDER_SHORT_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:your|test|fake|mock|demo|here|xxx+|none|null)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_MIN_SECRET_LEN = 12

_HTTP_BASE_RE = re.compile(r"^http://(?P<host>\[[0-9a-fA-F:]+\]|[^/:\s?#]+)", re.IGNORECASE)
_INTERNAL_SUFFIXES = (".local", ".internal", ".svc", ".cluster.local", ".lan", ".home", ".localhost", ".test", ".example")


def _scalar(raw: str) -> str:
    """The value text with an enclosing quote pair removed."""
    v = raw.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1].strip()
    if v[:1] in "\"'":
        return v[1:].strip()
    return v


def _is_reference_or_placeholder(value: str) -> bool:
    if not value or value.startswith(_REFERENCE_PREFIXES):
        return True
    if len(value) < _MIN_SECRET_LEN or " " in value:
        return True
    if _PLACEHOLDER_LONG_RE.search(value) or _PLACEHOLDER_SHORT_RE.search(value):
        return True
    return len(set(value)) <= 3  # `aaaaaaaaaaaa`, `************`


def _host_is_public(host: str) -> bool:
    h = host.strip("[]").lower().rstrip(".")
    if not h or "$" in h or "{" in h:
        return False
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        if "." not in h:  # single-label name: a compose/k8s service or `localhost`
            return False
        return not h.endswith(_INTERNAL_SUFFIXES)
    return ip.is_global


class LitellmProxyConfigGuard(Guard):
    id = "litellm-proxy-config"
    title = "LiteLLM proxy config YAML hardcodes a credential or uses cleartext HTTP to a remote api_base"
    area = "AI agent"

    # litellm_config.yaml: a LiteLLM proxy config with a literal master_key and a literal provider
    # api_key -> fires litellm-proxy-config/hardcoded-credential; an http:// api_base to a public
    # host -> fires litellm-proxy-config/cleartext-api-base.
    canary_plant = CanaryPlant(
        files={
            "litellm_config.yaml": (
                "model_list:\n"
                "  - model_name: gpt-4o\n"
                "    litellm_params:\n"
                "      model: openai/gpt-4o\n"
                "      api_key: k9Qz7vLm2XpR8sTd4WcN1bYh\n"
                "  - model_name: edge-llama\n"
                "    litellm_params:\n"
                "      model: openai/llama\n"
                "      api_base: http://llm.remote-host.net/v1\n"
                "general_settings:\n"
                "  master_key: Zp4Rt8Kw3NvB6mLq9XeS2uCa\n"
            ),
        },
        expects=frozenset({
            "litellm-proxy-config/hardcoded-credential",
            "litellm-proxy-config/cleartext-api-base",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        return True

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            r = rel(root, f)
            text = read(f)
            if not text or "model_list" not in text or "litellm_params" not in text:
                continue
            if not _MODEL_LIST_RE.search(text) or not _LITELLM_PARAMS_RE.search(text):
                continue
            if pragma_present(_PRAGMA, text, dialect="yaml"):
                continue
            # credential_scan=True: a deployment tree keeps full severity; a genuine test/example
            # path is downgraded (a real key pasted into a fixture is still a leak), not dropped.
            nonprod = is_nonproduct_path(r, profile.archive_segments, credential_scan=True)
            out.extend(self._scan(r, text, nonprod))
        return out

    def _scan(self, r: str, text: str, nonprod: bool) -> list[Finding]:
        out: list[Finding] = []
        code_lines = _blank_comments(text).splitlines()
        stack: list[tuple[int, str]] = []  # (indent, key) of the enclosing mappings
        for n, line in enumerate(code_lines, 1):
            m = _KEY_LINE_RE.match(line)
            if not m:
                continue
            indent = len(m.group("indent").expandtabs(2)) + (len(m.group("dash")) if m.group("dash") else 0)
            while stack and stack[-1][0] >= indent:
                stack.pop()
            key = m.group("key")
            value = _scalar(m.group("val"))
            if not value or value[0] in "|>&*":
                stack.append((indent, key))
                continue
            scope = {k for _, k in stack}
            if not scope & _SECRET_SCOPES:
                continue
            if key == "api_base" and "litellm_params" in scope:
                hit = _HTTP_BASE_RE.match(value)
                if hit and _host_is_public(hit.group("host")):
                    out.append(self._http_finding(r, n, hit.group("host")))
            elif (
                _CREDENTIAL_KEY_RE.search(key)
                and not _NOT_A_SECRET_KEY_RE.search(key)
                and not _is_reference_or_placeholder(value)
            ):
                out.append(self._cred_finding(r, n, key, nonprod))
        return out

    def _cred_finding(self, r: str, line: int, key: str, nonprod: bool) -> Finding:
        severity: Severity = "medium" if nonprod else "high"
        message = (
            f"LiteLLM proxy config sets `{key}` to a literal value. The config file is committed "
            "with the repo, so the credential is readable by anyone with repository access and "
            "stays in git history after a rotation."
        )
        if nonprod:
            message += " The file sits under a test/example path, so it is reported at reduced severity."
        return Finding(
            check_id=self.id,
            severity=severity,
            title=self.title,
            location=f"{r}:{line}",
            message=message,
            remediation=(
                "Reference the secret instead of embedding it: `api_key: os.environ/OPENAI_API_KEY` "
                "(or a secret-manager reference such as `aws_secret_manager/...`), and set the value "
                "in the deployment environment. Rotate any value that was committed."
            ),
            rule="litellm-proxy-config/hardcoded-credential",
            standards=list(_STANDARDS_CRED),
        )

    def _http_finding(self, r: str, line: int, host: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity="medium",
            title=self.title,
            location=f"{r}:{line}",
            message=(
                f"LiteLLM `api_base` uses cleartext http:// to the remote host {host!r}. Prompts, "
                "completions and the provider key in the request headers cross the network "
                "unencrypted."
            ),
            remediation="Use an https:// api_base, or keep the upstream on a private network address.",
            rule="litellm-proxy-config/cleartext-api-base",
            standards=list(_STANDARDS_HTTP),
        )


def _blank_comments(text: str) -> str:
    """`text` with YAML comments blanked, layout preserved. `comment_view` keeps ONLY comments, so
    its characters are subtracted from the original."""
    view = comment_view(text, "yaml")
    return "".join(" " if (v == c and c not in " \t\r\n") else c for c, v in zip(text, view, strict=True))
