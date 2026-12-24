"""Guard: a Tauri v2 app grants its webview a system power with no limit (a shell, any path, any host).

A Tauri app's frontend is a web page. What that page may do on the machine is set by capability
files (`src-tauri/capabilities/*.json`, `.json5`, `.toml`, or inline in `app.security.capabilities`):
each lists permissions, and a scoped permission carries an `allow` list saying which programs,
paths or URLs it covers. When the scope is unlimited, one script injected into the page (an XSS, a
compromised dependency, a rendered LLM answer) gets that power on the user's machine.

Rules, each read from a permission object's own `allow` scope:

- `shell-any-command` (high): `shell:allow-execute` or `shell:allow-spawn` whose scope runs a shell
  or an interpreter (`sh`, `bash`, `cmd`, `powershell`, `python`, `node`, ...) with any arguments
  (`"args": true`, or an argument validator). The page can run any code.
- `shell-any-args` (medium): the same for any other program, a sidecar included. The program is
  fixed but the page picks every flag and file it gets.
- `fs-any-path` (high when the capability can write or delete, else medium): an `fs:` scope of
  `**`, `/**`, `$HOME/**` or a drive root. The page reaches `~/.ssh` and every other file.
- `http-any-host` (medium): an `http:` scope whose URL host is `*`. The page can call any site,
  internal addresses included, from the user's machine.
- `remote-origin-ipc` (high when the capability also grants a power above, else medium): a
  capability with `remote.urls`, which hands its permissions to a website the app loads.
- `asset-protocol-any-file` (low): `app.security.assetProtocol` enabled with a `**` scope, so the page
  can load any file the user can read. Media players and file managers use this on purpose (15 of 89
  apps measured), so on its own it is low; it does count toward the CSP rule below.
- `weak-csp-with-system-access` (medium): the app's CSP is missing, or lets `script-src` run inline
  or `eval`ed code, AND one of the rules above fired in the same app. More than half of real apps
  have no CSP (55 of 89 measured, 2026-12-10), so a weak CSP alone is not reported.

A bare permission name grants nothing on its own: `shell:allow-execute` with no scope runs no
program (the plugin's `scope.rs` returns `NotFound` for a command that is not configured), so it is
never flagged. Tauri v1's `allowlist` and capabilities built in Rust code are not read. When
`app.security.capabilities` lists capability identifiers, only those files are read, as Tauri does.

Opt-out, as a comment in the file: `// security: allow-tauri-capability-overgrant` (JSON5) or
`# security: allow-tauri-capability-overgrant` (TOML). A plain `.json` has no comments, so the text
is matched raw there (a `"//"` key works).
"""
from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .base import (
    CanaryPlant,
    CommentDialect,
    Guard,
    comment_dialect_for,
    is_nonproduct_path,
    iter_files,
    iter_files_named,
    pragma_present,
    read,
    rel,
    strip_js_comments,
)

_PRAGMA = "security: allow-tauri-capability-overgrant"
_CONF_NAMES = ("tauri.conf.json", "tauri.conf.json5", "Tauri.toml")
_CAP_SUFFIXES = (".json", ".json5", ".toml")

_INTERPRETERS = frozenset({
    "sh", "bash", "zsh", "fish", "dash", "ash", "ksh", "csh", "tcsh", "cmd", "powershell", "pwsh",
    "python", "python3", "py", "node", "deno", "bun", "ruby", "perl", "php", "osascript", "wscript",
    "cscript", "mshta", "rundll32", "env", "sudo", "doas", "su",
})
_SHELL_RUN = frozenset({"shell:allow-execute", "shell:allow-spawn", "shell:allow-stdin-write"})
# Any path: `**`, `/**`, `$HOME/**`, a drive root, each optionally followed by `/*`.
_ANY_PATH = re.compile(r"^(?:\$HOME|[A-Za-z]:|)[/\\]?\*\*(?:[/\\]\*\*?)?$|^(?:\$HOME|[A-Za-z]:)[/\\]?$")
# Any host: `*` or `**` as the whole host, with or without a port, for http, https or `*`.
_ANY_HOST = re.compile(r"^(?:https?|\*{1,2})://\*{1,2}(?::(?:\*{1,2}|\d+))?(?:/.*)?$")
# The fs verbs that change a file. `fs:scope` is not one: a scope entry sets WHERE the other
# permissions reach and grants no verb of its own, so `fs:allow-read-file` + `fs:scope $HOME/**` is read-only.
_FS_WRITE = re.compile(r"(?:write|remove|rename|create|mkdir|copy|truncate|delete)", re.I)


# add(file, text, needle, severity, slug, title, message, fix): one finding, located at `needle`.
_Add = Callable[[Path, str, str, Severity, str, str, str, str], None]


@dataclass
class _App:
    """One Tauri app: its config, and what its capabilities grant."""
    conf: Path | None
    conf_text: str = ""
    listed: set[str] | None = None  # capability identifiers named in the config, if it names them
    powers: list[str] = field(default_factory=list)  # rule slugs fired for this app


def _load(f: Path, raw: str) -> object:
    """Parsed JSON, JSON5 (comments and trailing commas only) or TOML; None when it does not parse."""
    try:
        if f.suffix.lower() == ".toml":
            return tomllib.loads(raw)
        text = strip_js_comments(raw.lstrip("\ufeff"))
        if f.suffix.lower() == ".json5":
            text = re.sub(r",(\s*[}\]])", r"\1", text)
        return json.loads(text)
    except (ValueError, tomllib.TOMLDecodeError):
        return None


def _capabilities(doc: object) -> list[dict[str, object]]:
    """The capability objects in a capability file: one object, a list, or `{"capabilities": [...]}`."""
    if isinstance(doc, list):
        return [c for c in doc if isinstance(c, dict)]
    if isinstance(doc, dict):
        inner = doc.get("capabilities")
        if isinstance(inner, list) and "permissions" not in doc:
            return [c for c in inner if isinstance(c, dict)]
        return [doc]
    return []


def _dialect(f: Path) -> CommentDialect | None:
    """JSON5 has `//` comments, so only a comment counts there; `comment_dialect_for` has no JSON5 entry."""
    return "js" if f.suffix.lower() == ".json5" else comment_dialect_for(f)


def _line(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def _basename(cmd: str) -> str:
    name = re.split(r"[/\\]", cmd.strip())[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat|com)$", "", name)


def _any_args(args: object) -> bool:
    """`"args": true`, or a list holding a validator: the page chooses the arguments."""
    if args is True:
        return True
    return isinstance(args, list) and any(isinstance(a, dict) and "validator" in a for a in args)


class TauriCapabilityOvergrantGuard(Guard):
    id = "tauri-capability-overgrant"
    title = "Tauri app grants its webview a system power with no limit (shell, any path, any host)"
    area = "Web & browser"
    canary_plant = CanaryPlant(
        files={
            "src-tauri/capabilities/default.json": (
                '{"identifier": "default", "windows": ["main"], "permissions": [\n'
                '  {"identifier": "shell:allow-execute",\n'
                '   "allow": [{"name": "run", "cmd": "bash", "args": true}]},\n'
                '  {"identifier": "fs:allow-write-text-file", "allow": [{"path": "$HOME/**"}]},\n'
                '  {"identifier": "http:default", "allow": [{"url": "https://*"}]}\n'
                "]}\n"
            ),
        },
        expects=frozenset({
            "tauri-capability-overgrant/shell-any-command",
            "tauri-capability-overgrant/fs-any-path",
            "tauri-capability-overgrant/http-any-host",
            "tauri-capability-overgrant/weak-csp-with-system-access",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "tauri" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []

        def skip(f: Path) -> bool:
            return is_nonproduct_path(rel(root, f), profile.archive_segments)

        def add(f: Path, text: str, needle: str, severity: Severity, slug: str, title: str,
                message: str, fix: str) -> None:
            out.append(Finding(
                check_id=self.id,
                severity=severity,
                title=title,
                location=f"{rel(root, f)}:{_line(text, needle)}",
                message=message,
                remediation=(f"{fix} Suppress a reviewed case with `// {_PRAGMA}` (JSON5) or "
                             f"`# {_PRAGMA}` (TOML)."),
                rule=f"{self.id}/{slug}",
                standards=["OWASP:A05", "CWE-250"],
            ))

        apps: dict[Path, _App] = {}
        for conf in iter_files_named(root, *_CONF_NAMES):
            if skip(conf):
                continue
            raw = read(conf)
            app = apps.setdefault(conf.parent, _App(conf=conf))
            app.conf, app.conf_text = conf, raw
            doc = _load(conf, raw)
            security = _security(doc)
            # Read before the inline capabilities: the pragma silences every finding anchored in
            # this file, the capabilities written inline in it included.
            pragma = pragma_present(_PRAGMA, raw, dialect=_dialect(conf))
            listed = security.get("capabilities")
            if isinstance(listed, list) and listed:
                app.listed = {c for c in listed if isinstance(c, str)}
                for inline in (c for c in listed if isinstance(c, dict) and not pragma):
                    self._capability(conf, raw, inline, app, add)
            if not pragma and self._asset_protocol(conf, raw, security, add):
                app.powers.append("any file through asset://")

        for f in iter_files(root, _CAP_SUFFIXES):
            if f.parent.name != "capabilities" or skip(f):
                continue
            raw = read(f)
            if pragma_present(_PRAGMA, raw, dialect=_dialect(f)):
                continue
            app = apps.setdefault(f.parent.parent, _App(conf=None))
            for cap in _capabilities(_load(f, raw)):
                ident = cap.get("identifier")
                if app.listed is not None and ident not in app.listed:
                    continue  # not enabled: the config names its capabilities and this is not one
                self._capability(f, raw, cap, app, add)

        for app in apps.values():
            if app.conf is None or not app.powers:
                continue
            if pragma_present(_PRAGMA, app.conf_text, dialect=_dialect(app.conf)):
                continue
            weak = _weak_csp(_security(_load(app.conf, app.conf_text)))
            if weak:
                add(app.conf, app.conf_text, '"csp"' if '"csp"' in app.conf_text else "security",
                    "medium", "weak-csp-with-system-access",
                    "Tauri app has a weak CSP and grants its webview system access",
                    f"The app's Content-Security-Policy {weak}, and its capabilities grant the page "
                    f"{', '.join(sorted(set(app.powers)))}. One injected script, from an XSS, a "
                    "compromised dependency or rendered model output, then reaches the user's machine.",
                    "Set `app.security.csp` with a `script-src` that allows neither inline code nor "
                    "`eval`, and narrow the capabilities to what the page needs.")
        return out

    def _capability(self, f: Path, text: str, cap: dict[str, object], app: _App, add: _Add) -> None:
        raw_perms = cap.get("permissions")
        perms = [p for p in raw_perms if isinstance(p, (str, dict))] if isinstance(raw_perms, list) else []
        ids = [p if isinstance(p, str) else str(p.get("identifier", "")) for p in perms]
        can_write = any(i.startswith("fs:") and _FS_WRITE.search(i) for i in ids)
        found: list[str] = []
        for p in perms:
            if not isinstance(p, dict):
                continue
            ident = str(p.get("identifier", ""))
            raw_allow = p.get("allow")
            allow = [a for a in raw_allow if isinstance(a, dict)] if isinstance(raw_allow, list) else []
            for a in allow:
                if ident in _SHELL_RUN and _any_args(a.get("args")):
                    cmd = str(a.get("cmd") or a.get("name") or "")
                    needle = f'"{cmd}"' if cmd else ident
                    if not a.get("sidecar") and _basename(cmd) in _INTERPRETERS:
                        found.append("a shell")
                        add(f, text, needle, "high", "shell-any-command",
                            "Tauri webview can run any command through a shell or interpreter",
                            f"`{ident}` lets the page run `{cmd}` with any arguments, which is any "
                            "code on the user's machine.",
                            "Allow only the fixed programs the app needs, with fixed or narrowly "
                            "validated arguments, and never a shell or interpreter.")
                    else:
                        found.append("a program with any arguments")
                        add(f, text, needle, "medium", "shell-any-args",
                            "Tauri webview can run a program with any arguments",
                            f"`{ident}` lets the page run `{cmd or 'a sidecar'}` with arguments it "
                            "chooses, so it picks every flag and file the program gets.",
                            "Fix the arguments, or validate each one with a narrow pattern.")
                path = a.get("path")
                if ident.startswith("fs:") and isinstance(path, str) and _ANY_PATH.match(path.strip()):
                    found.append("any file")
                    add(f, text, f'"{path}"', "high" if can_write else "medium", "fs-any-path",
                        "Tauri webview can reach any file",
                        f"`{ident}` is scoped to `{path}`, so the page can "
                        f"{'read and change' if can_write else 'read'} every file the user can, "
                        "`~/.ssh` and browser profiles included.",
                        "Scope file access to the app's own folders (`$APPDATA/**`, a chosen "
                        "document folder).")
                url = a.get("url")
                if ident.startswith("http:") and isinstance(url, str) and _ANY_HOST.match(url.strip()):
                    found.append("any website")
                    add(f, text, f'"{url}"', "medium", "http-any-host",
                        "Tauri webview can send requests to any host",
                        f"`{ident}` is scoped to `{url}`, so the page can call any site from the "
                        "user's machine, outside the browser's CORS, internal addresses included.",
                        "List the hosts the app calls.")
        remote = cap.get("remote")
        urls = remote.get("urls") if isinstance(remote, dict) else None
        if isinstance(urls, list) and urls:
            add(f, text, '"remote"', "high" if found else "medium", "remote-origin-ipc",
                "Tauri capability is granted to a remote website",
                f"`remote.urls` ({', '.join(str(u) for u in urls[:3])}) gives a website the app loads "
                "this capability's permissions"
                + (f", which include {', '.join(sorted(set(found)))}." if found else "."),
                "Keep remote origins out of capabilities, or give them a separate capability with "
                "no system permissions.")
        app.powers.extend(found)

    def _asset_protocol(self, f: Path, text: str, security: dict[str, object], add: _Add) -> bool:
        proto = security.get("assetProtocol")
        if not isinstance(proto, dict) or not proto.get("enable"):
            return False
        scope = proto.get("scope")
        paths = scope if isinstance(scope, list) else (
            scope.get("allow") if isinstance(scope, dict) else None)
        wide = [p for p in paths or [] if isinstance(p, str) and _ANY_PATH.match(p.strip())]
        if wide:
            add(f, text, '"assetProtocol"', "low", "asset-protocol-any-file",
                "Tauri asset protocol can serve any file",
                f"`assetProtocol` is enabled with the scope `{wide[0]}`, so the page can load any file "
                "the user can read through `asset://`.",
                "Scope the asset protocol to the folders the app serves.")
        return bool(wide)


def _security(doc: object) -> dict[str, object]:
    """`app.security` (v2), or an empty dict."""
    app = doc.get("app") if isinstance(doc, dict) else None
    security = app.get("security") if isinstance(app, dict) else None
    return security if isinstance(security, dict) else {}


def _weak_csp(security: dict[str, object]) -> str:
    """Why the CSP is weak, or "" when it is not."""
    csp = security.get("csp")
    if csp is None or csp == "":
        return "is not set"
    if isinstance(csp, dict):
        script = csp.get("script-src", csp.get("default-src", ""))
        script = " ".join(script) if isinstance(script, list) else str(script)
    else:
        m = re.search(r"script-src([^;]*)", str(csp)) or re.search(r"default-src([^;]*)", str(csp))
        script = m.group(1) if m else ""
    if "'unsafe-inline'" in script:
        return "lets `script-src` run inline code"
    if re.search(r"'unsafe-eval'", script):
        return "lets `script-src` run `eval`"
    return ""
