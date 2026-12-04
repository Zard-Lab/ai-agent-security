"""Guard: a credential-bearing artifact committed to the repo (Terraform state, VPN client config,
kubeconfig, HAR capture) - checklist section 8, new item.

Some files are not source at all: they are the *output* of a tool run on a developer's machine, and
they carry live credentials by construction. Once committed, every contributor, CI log, fork and
scraped mirror can read them, and git history keeps them after the file is deleted.

* **Terraform state** (`terraform.tfstate`, `*.tfstate`, `*.tfstate.backup`) holds every attribute
  of every managed resource in plaintext: database passwords, private keys, access keys, outputs.
* **VPN client configs** - an OpenVPN profile with an inline `<auth-user-pass>` block, or a
  WireGuard `[Interface]` with a real `PrivateKey`.
* **kubeconfig** (`kubeconfig`, `*.kubeconfig`, a `config` inside a `.kube` directory) with a literal `token`,
  `client-key-data` or `password` in a user entry.
* **HAR captures** (`*.har`), a browser's network recording: `Authorization`, `Cookie` and
  `Set-Cookie` headers and form-posted passwords are saved verbatim, usually from a live session.

Every rule is verified from the file's CONTENT, not its name alone, and is silent on the placeholder
shape of the same file (an empty state skeleton, `<PRIVATE_KEY>`, `exec:`-based kubeconfig auth, a
redacted HAR). `applies()` is True on every repo: these are file checks by nature, so no stack
feature is needed.

"Committed" here means present in the scanned working tree and not gitignored: the guard walks
the tree (`walk_files`, honouring `.gitignore`), not the git index, because the guard sandbox has
no `git` subprocess. A file committed and later gitignored is still tracked but is not seen; an
untracked, un-ignored file is reported. See the design doc's Known limits.

Deliberately left out, because another guard already owns it: an inline PEM private key inside an
OpenVPN `<key>` block is a complete PEM header, which `hardcoded-private-key-in-source` already
reports CRITICAL on any file type, so this guard does not report it a second time. Also left out
because they could not be made precise: `.pcf` / `.mobileconfig` VPN profiles, OpenVPN
`tls-auth`/`tls-crypt` static keys, notebooks and directory exports.

Never prints the secret. A finding names the artifact, the field KIND found and a count; it never
quotes a value, so a report or SARIF upload cannot become a second copy of the leak.

Bounded and total. A file over its size cap is not parsed (disclosed in the design doc); JSON is
parsed with the stdlib and every failure (invalid, deeply nested, too large an integer) is a
silent skip, never a raise; line scans use string operations only, no regex, so no input shape is
super-linear.

Opt-out is owner-side only: an entry in the exceptions/baseline file (`agentsec-exceptions.json`),
or the path in `.agentsec/config.json` (`nonproduct_paths` demotes, `archive_paths` drops). There is
deliberately NO in-file pragma: JSON (state, HAR) has no comment syntax, and for the text formats
the marker would sit inside the very file being judged for carrying a secret, so whoever could
commit the credential could commit its own opt-out. `is_nonproduct_path` (tests, fixtures,
examples) drops a finding at its anchor; there is no pragma pass for that skip to void.
"""
from __future__ import annotations

import json
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity
from agentsec.walk import walk_files

from .base import CanaryPlant, Guard, is_nonproduct_path, read, rel

_RULE_TFSTATE = "sensitive-artifact-committed/terraform-state-committed"
_RULE_VPN = "sensitive-artifact-committed/vpn-client-config-committed"
_RULE_KUBE = "sensitive-artifact-committed/kubeconfig-credentials-committed"  # security: allow-credential-file-path
_RULE_HAR = "sensitive-artifact-committed/har-capture-committed"

# Per-rule standards: state is cleartext storage (CWE-312), VPN/kubeconfig are embedded credentials
# (CWE-798), a HAR is sensitive data in a file that leaves the machine (CWE-538).
_STD_TFSTATE = ["OWASP:A02", "CWE-312"]
_STD_VPN = ["OWASP:A02", "CWE-798"]
_STD_KUBE = ["OWASP:A02", "CWE-798"]
_STD_HAR = ["OWASP:A02", "CWE-538"]

# Size caps. A file over its cap is skipped whole (never partially parsed): a state or HAR beyond
# `_JSON_MAX_BYTES` is not examined, a VPN/kubeconfig text beyond its cap is not a client config.
_BOM = chr(0xFEFF)  # a UTF-8 byte-order mark json.loads rejects
_JSON_MAX_BYTES = 8 << 20
_TEXT_MAX_BYTES = 256 << 10
_KUBE_MAX_BYTES = 1 << 20
_HAR_MAX_ENTRIES = 50_000

# Values that mean "no real secret here". Whole-value matches (after lowercasing) ...
_PLACEHOLDER_WORDS = frozenset({
    "", "password", "passwd", "secret", "token", "changeme", "change-me", "none", "null", "nil",
    "redacted", "omitted", "dummy", "example", "placeholder", "todo", "tbd", "foo", "bar", "test",
    "admin", "user", "username", "your-password", "yourpassword", "[redacted]", "<redacted>",
})
# ... and fragments that make a value a template/redaction wherever they appear.
_PLACEHOLDER_FRAGMENTS = (
    "${", "$(", "{{", "}}", "<", ">", "redact", "omitted", "placeholder", "changeme", "your_",
    "your-", "yourtoken", "example", "xxxx", "****", "....", "$env", "%(", "<%",
)
_B64 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


def _is_placeholder(value: str) -> bool:
    """True when `value` is empty, a template/env reference, a redaction or a dummy filler."""
    v = value.strip().strip("\"'").strip()
    low = v.lower()
    if low in _PLACEHOLDER_WORDS:
        return True
    if any(frag in low for frag in _PLACEHOLDER_FRAGMENTS):
        return True
    return len(set(low)) == 1  # `xxxxxxxx`, `00000000`, `********`


def _real_secret(value: str, min_len: int) -> bool:
    v = value.strip().strip("\"'").strip()
    return len(v) >= min_len and not _is_placeholder(v)


def _size(f: Path) -> int:
    try:
        return f.stat().st_size
    except OSError:
        return -1


def _load_json(f: Path) -> object | None:
    """The parsed JSON of `f`, or None for anything unreadable, over-cap, invalid or too deep."""
    size = _size(f)
    if size < 0 or size > _JSON_MAX_BYTES:
        return None
    text = read(f).lstrip(_BOM)
    try:
        data: object = json.loads(text)
    except (ValueError, RecursionError, MemoryError):
        return None
    return data


def _plural(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


# --- 1. Terraform state ------------------------------------------------------------------------


def _is_state_name(lname: str) -> bool:
    return lname.endswith((".tfstate", ".tfstate.backup"))


def _state_counts(data: object) -> tuple[int, int] | None:
    """(resources, outputs) of a Terraform state document, or None when `data` is not state or
    carries neither (an empty skeleton). Handles format 4 (`resources` list, `outputs` map) and the
    pre-0.12 format 3 (`modules[].resources` / `modules[].outputs`)."""
    if not isinstance(data, dict) or not isinstance(data.get("terraform_version"), str):
        return None
    if not any(k in data for k in ("serial", "lineage", "resources", "modules")):
        return None
    resources = data.get("resources")
    outputs = data.get("outputs")
    n_res = len(resources) if isinstance(resources, list) else 0
    n_out = len(outputs) if isinstance(outputs, dict) else 0
    modules = data.get("modules")
    if isinstance(modules, list):
        for mod in modules[:1000]:
            if not isinstance(mod, dict):
                continue
            mres, mout = mod.get("resources"), mod.get("outputs")
            n_res += len(mres) if isinstance(mres, (dict, list)) else 0
            n_out += len(mout) if isinstance(mout, dict) else 0
    if n_res == 0 and n_out == 0:
        return None
    return n_res, n_out


# --- 2. VPN client configs ---------------------------------------------------------------------

_OPENVPN_DIRECTIVES = frozenset({
    "client", "remote", "dev", "proto", "tls-client", "nobind", "persist-key", "persist-tun",
    "remote-cert-tls", "verb", "cipher", "auth",
})


def _strip_trailing_comment(value: str) -> str:
    for sep in (" #", "\t#", " ;", "\t;"):
        i = value.find(sep)
        if i >= 0:
            value = value[:i]
    return value.strip()


def _openvpn_inline_creds(lines: list[str], is_conf: bool) -> bool:
    """True for an `<auth-user-pass>` block holding a username line and a real password line.
    For a `.conf` (an ambiguous extension) the file must also read as OpenVPN."""
    if is_conf:
        seen = {ln.split(None, 1)[0].lower() for ln in lines if ln.strip() and not ln.lstrip().startswith(("#", ";"))}
        if len(seen & _OPENVPN_DIRECTIVES) < 2:
            return False
    block: list[str] | None = None
    for raw in lines:
        s = raw.strip()
        low = s.lower()
        if low == "<auth-user-pass>":
            block = []
        elif low == "</auth-user-pass>":
            if block is not None and len(block) >= 2 and _real_secret(block[1], 1):
                return True
            block = None
        elif block is not None and s and not s.startswith(("#", ";")):
            block.append(s)
    return False


def _wireguard_private_key(lines: list[str]) -> bool:
    """True for a `[Interface]` section whose `PrivateKey` is a real 44-char base64 key."""
    section = ""
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1].strip().lower()
            continue
        if section != "interface":
            continue
        key, sep, value = s.partition("=")
        if not sep or key.strip().lower() != "privatekey":
            continue
        v = _strip_trailing_comment(value).strip("\"'")
        if len(v) == 44 and v[43] == "=" and all(c in _B64 for c in v) and len(set(v[:43])) >= 8:
            return True
    return False


def _vpn_findings(f: Path) -> list[tuple[Severity, str]]:
    lname = f.name.lower()
    size = _size(f)
    if size < 0 or size > _TEXT_MAX_BYTES:
        return []
    text = read(f)
    low = text.lower()
    is_ovpn = lname.endswith(".ovpn")
    if not is_ovpn and "[interface]" not in low and "<auth-user-pass>" not in low:
        return []
    lines = text.splitlines()
    found: list[tuple[Severity, str]] = []
    if not is_ovpn and _wireguard_private_key(lines):
        found.append(("high", "a WireGuard `[Interface]` section with a literal private key"))
    if "<auth-user-pass>" in low and _openvpn_inline_creds(lines, is_conf=not is_ovpn):
        found.append(("medium", "an OpenVPN `<auth-user-pass>` block with an inline username and password"))
    return found


# --- 3. kubeconfig -----------------------------------------------------------------------------

_KUBE_KEYS = {
    "token": ("token", 8),
    "client-key-data": ("client-key-data", 32),
    "password": ("password", 3),
}


def _is_kube_name(f: Path) -> bool:
    lname = f.name.lower()
    if lname in ("kubeconfig", "kubeconfig.yaml", "kubeconfig.yml"):
        return True
    if lname.endswith((".kubeconfig", ".kubeconfig.yaml", ".kubeconfig.yml")):
        return True
    return lname == "config" and f.parent.name.lower() == ".kube"


def _yaml_scalar(rest: str) -> str:
    """A one-line YAML scalar's text: quoted value up to its closing quote, else up to ` #`."""
    rest = rest.strip()
    if rest[:1] in ("'", '"'):
        end = rest.find(rest[0], 1)
        return rest[1:end] if end > 0 else rest[1:]
    i = rest.find(" #")
    return (rest[:i] if i >= 0 else rest).strip()


def _kube_credentials(lines: list[str]) -> list[str]:
    """The credential KINDS (`token`, `client-key-data`, `password`) held as real literals in the
    `users:` section of a `kind: Config` document. Command-based auth (`exec:`, `auth-provider`),
    file references (`client-key`, `tokenFile`) and templated values never match."""
    is_config = any(
        ln.rstrip().replace('"', "").replace("'", "").replace(" ", "") == "kind:Config" for ln in lines
    )
    if not is_config:
        return []
    kinds: list[str] = []
    in_users = False
    for ln in lines:
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        if ln[0] not in (" ", "\t", "-"):  # a new top-level key ends (or opens) the section
            in_users = ln.split("#", 1)[0].strip() == "users:"
            continue
        if not in_users:
            continue
        key, sep, rest = ln.strip().lstrip("-").strip().partition(":")
        spec = _KUBE_KEYS.get(key.strip())
        if sep and spec is not None and _real_secret(_yaml_scalar(rest), spec[1]):
            if spec[0] == "client-key-data" and not all(c in _B64 for c in _yaml_scalar(rest)):
                continue
            if spec[0] not in kinds:
                kinds.append(spec[0])
    return kinds


# --- 4. HAR ------------------------------------------------------------------------------------

_HAR_HEADERS = {"authorization": "Authorization header", "cookie": "Cookie header", "set-cookie": "Set-Cookie header"}
_PASSWORD_FIELDS = frozenset({"password", "passwd", "pwd", "pass", "passphrase"})
_TOKEN_FIELDS = frozenset({
    "token", "access_token", "refresh_token", "id_token", "auth_token", "api_key", "apikey",
    "client_secret", "secret", "session_token", "csrf_token",
})
_AUTH_SCHEMES = ("bearer ", "basic ", "token ", "digest ", "negotiate ")


def _har_header_real(kind: str, value: str) -> bool:
    v = value.strip()
    if kind == "authorization":
        low = v.lower()
        for scheme in _AUTH_SCHEMES:
            if low.startswith(scheme):
                v = v[len(scheme):]
                break
        return _real_secret(v, 8)
    pairs = v.split(";")
    if kind == "set-cookie":
        pairs = pairs[:1]  # the rest are attributes (Path, Expires, ...)
    for pair in pairs:
        _, sep, val = pair.partition("=")
        if sep and _real_secret(val, 8):
            return True
    return False


def _field_kind(name: str) -> str | None:
    n = name.strip().lower().replace("-", "_")
    if n in _PASSWORD_FIELDS or n.endswith("_password"):
        return "password"
    if n in _TOKEN_FIELDS or n.endswith(("_token", "_secret")):
        return "token"
    return None


def _har_scan_pairs(pairs: object, found: dict[str, int], *, headers: bool) -> None:
    if not isinstance(pairs, list):
        return
    for item in pairs[:10_000]:
        if not isinstance(item, dict):
            continue
        name, value = item.get("name"), item.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        if headers:
            kind = name.strip().lower()
            if kind in _HAR_HEADERS and _har_header_real(kind, value):
                found[_HAR_HEADERS[kind]] = found.get(_HAR_HEADERS[kind], 0) + 1
        else:
            fk = _field_kind(name)
            if fk is not None and _real_secret(value, 4):
                label = f"postData {fk} field"
                found[label] = found.get(label, 0) + 1


def _har_scan_post_data(post: object, found: dict[str, int]) -> None:
    if not isinstance(post, dict):
        return
    _har_scan_pairs(post.get("params"), found, headers=False)
    text = post.get("text")
    if not isinstance(text, str) or not text:
        return
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            body = json.loads(stripped)
        except (ValueError, RecursionError, MemoryError):
            return
        if isinstance(body, dict):
            _har_scan_pairs(
                [{"name": k, "value": v} for k, v in body.items() if isinstance(v, str)], found, headers=False
            )
    elif "=" in text:
        pairs = []
        for part in text.split("&")[:10_000]:
            k, sep, v = part.partition("=")
            if sep:
                pairs.append({"name": k, "value": v})
        _har_scan_pairs(pairs, found, headers=False)


def _har_kinds(data: object) -> dict[str, int]:
    found: dict[str, int] = {}
    log = data.get("log") if isinstance(data, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        return found
    for entry in entries[:_HAR_MAX_ENTRIES]:
        if not isinstance(entry, dict):
            continue
        for side in ("request", "response"):
            part = entry.get(side)
            if not isinstance(part, dict):
                continue
            _har_scan_pairs(part.get("headers"), found, headers=True)
            cookies = part.get("cookies")
            if isinstance(cookies, list):
                for c in cookies[:10_000]:
                    if isinstance(c, dict) and isinstance(c.get("value"), str) and _real_secret(c["value"], 8):
                        found["cookie entry"] = found.get("cookie entry", 0) + 1
            if side == "request":
                _har_scan_post_data(part.get("postData"), found)
    return found


# --- the guard ---------------------------------------------------------------------------------


class SensitiveArtifactCommittedGuard(Guard):
    id = "sensitive-artifact-committed"
    title = "Credential-bearing artifact (Terraform state, VPN config, kubeconfig, HAR) committed to the repo"
    area = "Secrets"

    # One plant per rule, each the minimal verified shape. FIRE-strings: a state with a `resources`
    # entry, a WireGuard `[Interface]` whose key is a 44-char base64 value built from fragments (so
    # this source holds no real-looking key), a kubeconfig user with a literal token, and a HAR with
    # an Authorization header. None carries another guard's suppressor marker.
    canary_plant = CanaryPlant(
        files={
            "canary-infra/terraform.tfstate": (
                '{"version": 4, "terraform_version": "1.5.0", "serial": 3, "lineage": "canary",\n'
                ' "outputs": {}, "resources": [{"type": "null_resource", "name": "canary", "instances": []}]}\n'
            ),
            "canary-vpn/wg-canary.conf": (
                "[Interface]\nPrivateKey = " + "kT3pQ9xLm2vB7nR5" + "cW8yH1dF4gJ6sA0z" + "UeIoXaPb2Mc=" + "\n"
                "Address = 10.8.0.2/32\n"
            ),
            "canary-kube/canary.kubeconfig": (
                "apiVersion: v1\nkind: Config\nclusters: []\nusers:\n- name: canary\n  user:\n"
                "    token: canarytokenvalue0123456789\n"
            ),
            "canary-capture/session.har": (
                '{"log": {"version": "1.2", "entries": [{"request": {"method": "GET", "headers": '
                '[{"name": "Authorization", "value": "Bearer canarycapturevalue0123"}]}}]}}\n'
            ),
        },
        expects=frozenset({_RULE_TFSTATE, _RULE_VPN, _RULE_KUBE, _RULE_HAR}),
    )

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        # File checks by nature: a committed state file or capture is a leak on any stack.
        return True

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in walk_files(root):
            lname = f.name.lower()
            is_state = _is_state_name(lname)
            is_vpn = lname.endswith((".ovpn", ".conf"))
            is_kube = _is_kube_name(f)
            is_har = lname.endswith(".har")
            if not (is_state or is_vpn or is_kube or is_har):
                continue
            rp = rel(root, f)
            if is_nonproduct_path(rp, profile.archive_segments):
                continue
            if is_state and ".terraform" not in rp.replace("\\", "/").split("/")[:-1]:
                out.extend(self._state(rp, f))
            if is_vpn:
                out.extend(self._vpn(rp, f))
            if is_kube:
                out.extend(self._kube(rp, f))
            if is_har:
                out.extend(self._har(rp, f))
        return out

    def _finding(self, rp: str, severity: Severity, rule: str, standards: list[str],
                 message: str, remediation: str) -> Finding:
        return Finding(
            check_id=self.id, severity=severity, title=self.title, location=f"{rp}:1",
            message=message, remediation=remediation, rule=rule, standards=list(standards),
        )

    def _state(self, rp: str, f: Path) -> list[Finding]:
        counts = _state_counts(_load_json(f))
        if counts is None:
            return []
        n_res, n_out = counts
        return [self._finding(
            rp, "high", _RULE_TFSTATE, _STD_TFSTATE,
            f"'{f.name}' is Terraform state holding {_plural(n_res, 'resource')} and "
            f"{_plural(n_out, 'output')}. State stores every resource attribute in plaintext "
            "(database passwords, private keys, access keys), so anyone who can read this "
            "repository can read them; values are not shown here.",
            "Remove the file from the repo and its history, rotate every secret it could hold, "
            "add `*.tfstate*` to .gitignore and move state to a remote backend with encryption "
            "and access control.",
        )]

    def _vpn(self, rp: str, f: Path) -> list[Finding]:
        return [
            self._finding(
                rp, sev, _RULE_VPN, _STD_VPN,
                f"'{f.name}' is a VPN client config containing {what}. Anyone who can read this "
                "repository can connect to the VPN as this user; the value is not shown here.",
                "Remove the file from the repo and its history, revoke and reissue the VPN "
                "credential, and distribute client configs through a secret store instead.",
            )
            for sev, what in _vpn_findings(f)
        ]

    def _kube(self, rp: str, f: Path) -> list[Finding]:
        size = _size(f)
        if size < 0 or size > _KUBE_MAX_BYTES:
            return []
        kinds = _kube_credentials(read(f).splitlines())
        if not kinds:
            return []
        return [self._finding(
            rp, "high", _RULE_KUBE, _STD_KUBE,
            f"'{f.name}' is a kubeconfig with literal credentials in a user entry "
            f"({', '.join(kinds)}). Anyone who can read this repository can act as that cluster "
            "user; values are not shown here.",
            "Remove the file from the repo and its history, revoke the credential in the cluster, "
            "and use exec/auth-provider based auth or a gitignored kubeconfig instead.",
        )]

    def _har(self, rp: str, f: Path) -> list[Finding]:
        found = _har_kinds(_load_json(f))
        if not found:
            return []
        detail = ", ".join(f"{_plural(n, 'value')} in {kind}" if kind.endswith("header") or kind == "cookie entry"
                           else _plural(n, kind) for kind, n in sorted(found.items()))
        return [self._finding(
            rp, "medium", _RULE_HAR, _STD_HAR,
            f"'{f.name}' is a HAR network capture that records {detail}. Captures usually come "
            "from a live session, so the saved credentials may still be valid; values are not shown here.",
            "Delete the capture from the repo and its history, end the recorded sessions and rotate "
            "the tokens, and strip auth headers, cookies and form bodies before sharing a HAR.",
        )]
