"""Guard: a desktop app's auto-updater is set up to accept an update it cannot verify.

An auto-updater is a remote-code-execution channel the vendor opens on purpose: whatever the update
feed serves, the app installs and runs. Its two protections are the channel (HTTPS) and the check
that the payload was signed by the publisher. This guard reads the config files of the three common
updaters and flags a setting that turns either protection off:

- **electron-builder / electron-updater** (`package.json` `build`, `electron-builder.{yml,yaml,json,
  json5,toml}`, `app-update.yml`): `verifyUpdateCodeSignature: false` (high: the Windows signature
  check is skipped, the bypass behind CVE-2024-39698 and the 2020 electron-updater signing bypass),
  `allowDowngrade: true` (medium: an attacker who can serve an older, vulnerable build can install
  it), and a `publish` `url` that is plain `http://` (high).
- **Tauri** (`tauri.conf.json`, `tauri.conf.json5`, `Tauri.toml`), inside the `updater` settings:
  `dangerousInsecureTransportProtocol: true` (high: the updater accepts a plain-HTTP endpoint), or
  without it an `endpoints` entry that is plain `http://` (medium: a release build refuses it, so the
  app stops updating).
- **Sparkle** (`Info.plist`): a `SUFeedURL` that is plain `http://` (high; the 2016 Sparkle MITM).

`localhost`, loopback and `0.0.0.0` hosts are skipped: a developer's own update server is not a
channel an attacker can sit on. A file under a test, example or fixture path is skipped too.

Config files only: a README or doc that quotes one of these settings is never read. An updater that
is configured in code (a Go or Rust self-update library, a Squirrel setup) and "no public key
pinned" are not judged; Tauri refuses to start its updater without a public key, and Sparkle's
key check lives in the built app, so neither is a config-file fact.

Opt-out, as a comment in the file: `# security: allow-updater-integrity-disabled` (YAML or TOML) or
`// security: allow-updater-integrity-disabled` (JSON5 and JS). A plain `.json` and a `.plist` have
no comments, so the text is matched raw there (a `"//"` key or an XML comment works).
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .base import (
    CanaryPlant,
    Guard,
    comment_dialect_for,
    is_nonproduct_path,
    iter_files,
    iter_files_named,
    pragma_present,
    read,
    rel,
    strip_hash_comments,
    strip_js_comments,
)

_PRAGMA = "security: allow-updater-integrity-disabled"

_BUILDER_NAMES = (
    "package.json", "electron-builder.yml", "electron-builder.yaml", "electron-builder.json",
    "electron-builder.json5", "electron-builder.toml", "app-update.yml", "dev-app-update.yml",
)
_TAURI_NAMES = ("tauri.conf.json", "tauri.conf.json5", "Tauri.toml")
_PLIST_NAMES = ("Info.plist",)
_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")

# A loopback authority: the host, then an optional port, which a dev config may template
# (`${PORT}`, `{{port}}`). Matched in the source text at the URL's start, never on a capture: see
# `_is_local` for what has to follow it.
_LOOPBACK = re.compile(
    r"http://(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0|[\w-]+\.localhost)"
    r"(?::(?:\d+|\$\{[\w.]+\}|\{\{[ \t]*[\w.]+[ \t]*\}\}))?",
    re.I,
)
_SPACE = re.compile(r"\s*")
# The optional bracketed host is IPv6: without it `http://[::1]:3000/x` would be cut at its own `]`.
_HTTP_URL = re.compile(r"""http://(?:\[[0-9a-f:.]+\])?[^\s"'<>\]),]*""", re.I)

# YAML accepts `False` and `TRUE` too.
_VERIFY_OFF = re.compile(r"""["']?verifyUpdateCodeSignature["']?\s*[:=]\s*(?i:false)\b""")
_DOWNGRADE_CFG = re.compile(r"""["']?allowDowngrade["']?\s*[:=]\s*(?i:true)\b""")
_DOWNGRADE_JS = re.compile(r"\ballowDowngrade\s*=\s*true\b")
_TAURI_INSECURE = re.compile(
    r"""["']?dangerous(?:InsecureTransportProtocol|-insecure-transport-protocol)["']?\s*[:=]\s*true\b"""
)
# Group 1 is the quote the value opened with (empty for a bare YAML value), group 2 the URL.
_URL_KEY = re.compile(r"""(?<![\w-])["']?url["']?\s*[:=]\s*(["']?)(http://(?:\[[0-9a-f:.]+\])?[^\s"',\]]*)""", re.I)
# `publish:` opening a block, optionally with an anchor or a tag (`publish: &feed`, `publish: !!map`).
# Group 2 is the rest of the line; `_yaml_blocks` accepts it only when every token on it is an anchor
# or a tag. Checked in code, not as a repeated group, so the pattern carries no nested quantifier.
_YAML_PUBLISH = re.compile(r"""^([ \t]*(?:-[ \t]+)?)["']?publish["']?\s*:([ \t][^\n]*)?$""")
_TOML_HEADER = re.compile(r"^\s*\[{1,2}([^\[\]]+)\]{1,2}$")
_BRACKET = re.compile(r"[\[\]{}]")
# A key whose value opens a bracket. Spelled out per key, so the ReDoS lint can read each pattern.
_BRACKET_KEYS = {
    "publish": re.compile(r"""(?<![\w-])["']?publish["']?\s*[:=]\s*(?=[\[{])"""),
    "updater": re.compile(r"""(?<![\w-])["']?updater["']?\s*[:=]\s*(?=[\[{])"""),
    "endpoints": re.compile(r"""(?<![\w-])["']?endpoints["']?\s*[:=]\s*(?=[\[{])"""),
}
_PLIST_FEED = re.compile(r"<key>\s*SUFeedURL\s*</key>\s*<string>\s*(http://[^<\s]+)\s*</string>", re.I)
_XML_COMMENT = re.compile(r"<!--.*?-->", re.S)

_STANDARDS = ["OWASP:A08", "CWE-494"]
_STANDARDS_HTTP = ["OWASP:A08", "CWE-494", "CWE-319"]


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _skip_space(text: str, pos: int) -> int:
    m = _SPACE.match(text, pos)
    return m.end() if m else pos


def _is_local(text: str, start: int, closer: str) -> bool:
    """Whether the URL at `text[start]` is on a loopback host. Judged on the source text, because a
    capture stops at a delimiter that may sit inside userinfo (`http://localhost,x@evil.com/`). The
    host counts only when what follows it really ends the authority: a path, query or fragment, or the
    end of the value as it was opened, `closer` (the quote, or `<` in a plist; empty for a bare YAML
    value). Anything else is not local, so a doubtful URL is reported."""
    m = _LOOPBACK.match(text, start)
    if m is None:
        return False
    after = m.end()
    if text.startswith(("/", "?", "#"), after):
        return True
    if closer == "<":  # a plist <string>, which `_PLIST_FEED` already holds to whitespace, then `</string>`
        return text.startswith("<", _skip_space(text, after))
    if closer:
        # A doubled quote is YAML's single-quote escape (`'http://localhost''@evil.com/'` is the
        # value `http://localhost'@evil.com/`), so it continues the value rather than ending it.
        return text.startswith(closer, after) and not text.startswith(closer * 2, after)
    return _bare_value_ends(text, start, after)


def _bare_value_ends(text: str, start: int, after: int) -> bool:
    """Whether a bare YAML value that holds a URL from `start` ends at `after`. In block context it
    runs to the end of the line, so `url: http://localhost, x@evil.com` is one scalar whose host a URL
    parser reads as evil.com; only flow closers may trail (they make no host), and a deeper-indented
    next line would fold into the value. In a flow mapping or sequence a `}` or `]` ends it, and so
    does a `,` that a space or the line end follows."""
    line = text[text.rfind("\n", 0, start) + 1:start]
    nl = text.find("\n", after)
    nl = len(text) if nl < 0 else nl
    rest = text[after:nl].strip()
    nxt = _skip_space(text, nl)  # the first character of the next line that holds anything
    if line.count("{") + line.count("[") > line.count("}") + line.count("]"):  # flow context
        if rest:
            return rest[0] in "}]" or (rest[0] == "," and rest[1:2] in ("", " ", "\t"))
        return text[nxt:nxt + 1] in ("", ",", "}", "]")
    if rest.strip(",}] \t"):
        return False
    key_column = len(line) - len(line.lstrip(" \t-"))
    return nxt == len(text) or nxt - (text.rfind("\n", 0, nxt) + 1) <= key_column


def _shown(url: str) -> str:
    """`url` without the `}` of a flow mapping it was captured with (`{url: http://a.test/x}`); a
    balanced template such as `{arch}` is kept."""
    while url.endswith("}") and url.count("}") > url.count("{"):
        url = url[:-1]
    return url


def _comment_free(f: Path, raw: str) -> str:
    raw = raw.replace("\ufeff", " ", 1) if raw.startswith("\ufeff") else raw  # a BOM from a Windows editor
    name = f.name.lower()
    if name.endswith((".yml", ".yaml", ".toml")):
        return strip_hash_comments(raw)
    if name.endswith((".json", ".json5")):
        return strip_js_comments(raw)
    if name.endswith(".plist"):
        return _XML_COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), raw)
    return raw


def _bracket_values(text: str, mask: str, key: str) -> list[tuple[int, int]]:
    """The `(start, end)` span of every `{...}` or `[...]` value of `key`, in JSON, JSON5 or a flow
    mapping. Brackets are counted on `mask` (same length, strings blanked), so one inside a string is
    not structure. A key nested in a span already taken is part of that span; an unclosed value runs
    to the end of the text."""
    spans: list[tuple[int, int]] = []
    end = 0
    for m in _BRACKET_KEYS[key].finditer(text):
        start = m.end()
        if start < end or mask[start] not in "[{":
            continue
        depth = 0
        end = len(text)
        for b in _BRACKET.finditer(mask, start):
            depth += 1 if b.group() in "[{" else -1
            if depth == 0:
                end = b.end()
                break
        spans.append((start, end))
    return spans


def _yaml_blocks(text: str, key: re.Pattern[str]) -> list[tuple[int, int]]:
    """The span of every block under a YAML `key:` line: the lines indented deeper than the key, and
    list items at the key's own indent."""
    spans: list[tuple[int, int]] = []
    indent: int | None = None
    start = pos = 0
    for line in text.splitlines(keepends=True):
        body = line.strip()
        if body and indent is not None:
            depth = len(line) - len(line.lstrip())
            if depth < indent or (depth == indent and not body.startswith("- ")):
                spans.append((start, pos))
                indent = None
        if indent is None and (m := key.match(line.rstrip())) and all(
            tok[0] in "&!" for tok in (m.group(2) or "").split()
        ):
            indent, start = len(m.group(1)), pos + len(line)
        pos += len(line)
    if indent is not None:
        spans.append((start, len(text)))
    return spans


def _toml_tables(text: str, name: str) -> list[tuple[int, int]]:
    """The span of every TOML table whose dotted header has `name` as a segment."""
    spans: list[tuple[int, int]] = []
    start: int | None = None
    pos = 0
    for line in text.splitlines(keepends=True):
        if m := _TOML_HEADER.match(line.rstrip()):
            if start is not None:
                spans.append((start, pos))
            parts = [p.strip().strip("\"'") for p in m.group(1).split(".")]
            start = pos + len(line) if name in parts else None
        pos += len(line)
    if start is not None:
        spans.append((start, len(text)))
    return spans


def _mask(f: Path, text: str) -> str:
    """`text` with JSON and JSON5 strings blanked. YAML and TOML are read as they are: the brackets a
    feed url can hold (`[::1]`, `${arch}`) come in pairs."""
    return strip_js_comments(text, strip_strings=True) if f.suffix.lower() in (".json", ".json5") else text


# The block-form YAML key patterns. Only `publish` is read from YAML (Tauri has no YAML config), so
# any other key is a `KeyError` here rather than a silent read of the `publish` blocks.
_YAML_BLOCK_KEYS = {"publish": _YAML_PUBLISH}


def _spans(f: Path, text: str, key: str) -> list[tuple[int, int]]:
    """Where the value of `key` sits in a config file of any of the formats read here. A YAML file is
    read for `publish` only."""
    spans = _bracket_values(text, _mask(f, text), key)
    suffix = f.suffix.lower()
    if suffix in (".json", ".json5"):
        return spans
    if suffix == ".toml":
        return spans + _toml_tables(text, key)
    return spans + _yaml_blocks(text, _YAML_BLOCK_KEYS[key])


class UpdaterIntegrityDisabledGuard(Guard):
    id = "updater-integrity-disabled"
    title = "Desktop app auto-updater accepts an update it cannot verify (unsigned or plain HTTP)"
    area = "Dependencies"
    canary_plant = CanaryPlant(
        files={
            "electron-builder.yml": (
                "win:\n  verifyUpdateCodeSignature: false\n"
                "publish:\n  provider: generic\n  url: http://updates.example-app.test/win\n"
            ),
            "src-tauri/tauri.conf.json": (
                '{"plugins": {"updater": {"pubkey": "x", "dangerousInsecureTransportProtocol": true, '
                '"endpoints": ["http://updates.example-app.test/{{target}}"]}}}\n'
            ),
            "mac/Info.plist": (
                "<plist><dict><key>SUFeedURL</key>"
                "<string>http://updates.example-app.test/appcast.xml</string></dict></plist>\n"
            ),
        },
        expects=frozenset({
            "updater-integrity-disabled/verify-signature-disabled",
            "updater-integrity-disabled/plain-http-feed",
            "updater-integrity-disabled/tauri-insecure-transport",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:
        return bool({"electron", "tauri", "sparkle"} & profile.features)

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []

        def add(f: Path, line: int, severity: Severity, slug: str, title: str, message: str, fix: str,
                standards: list[str]) -> None:
            out.append(
                Finding(
                    check_id=self.id,
                    severity=severity,
                    title=title,
                    location=f"{rel(root, f)}:{line}",
                    message=message,
                    remediation=(
                        f"{fix} Suppress a reviewed, intentional case with "
                        f"`# {_PRAGMA}` (or `//` in a JSON5 or JS file)."
                    ),
                    rule=f"{self.id}/{slug}",
                    standards=standards,
                )
            )

        def http_feed(f: Path, line: int, text: str, start: int, closer: str, url: str, where: str) -> None:
            if _is_local(text, start, closer):
                return
            add(f, line, "high", "plain-http-feed", f"{where} update feed is plain HTTP",
                f"The update feed `{_shown(url)}` is fetched over plain HTTP, so anyone on the network "
                "path can serve the app a different update (and, with signing off or unpinned, run it).",
                "Serve the feed over HTTPS.", _STANDARDS_HTTP)

        def configs(names: tuple[str, ...]) -> list[Path]:
            return [f for f in iter_files_named(root, *names)
                    if not is_nonproduct_path(rel(root, f), profile.archive_segments)]

        # electron-builder / electron-updater config files
        for f in configs(_BUILDER_NAMES):
            raw = read(f)
            if pragma_present(_PRAGMA, raw, dialect=comment_dialect_for(f)):
                continue
            text = _comment_free(f, raw)
            if f.name == "package.json" and "verifyUpdateCodeSignature" not in text \
                    and "publish" not in text and "allowDowngrade" not in text:
                continue
            for m in _VERIFY_OFF.finditer(text):
                add(f, _line_of(text, m.start()), "high", "verify-signature-disabled",
                    "electron-updater signature check is turned off",
                    "`verifyUpdateCodeSignature: false` makes the updater install a Windows update "
                    "without checking its publisher signature, so a hijacked feed or a swapped file "
                    "runs as the app (the CVE-2024-39698 class).",
                    "Remove the setting (the default is to verify) and sign releases.", _STANDARDS)
            for m in _DOWNGRADE_CFG.finditer(text):
                add(f, _line_of(text, m.start()), "medium", "downgrade-allowed",
                    "Updater is allowed to install an older version",
                    "`allowDowngrade: true` lets an attacker who can serve the feed push an older, "
                    "vulnerable build.", "Remove it, or enable it only for a deliberate rollback.",
                    _STANDARDS)
            # `app-update.yml` is the feed setting itself, with no `publish` key around it. Everywhere
            # else a `url` is a feed only inside `publish`.
            whole = [(0, len(text))] if f.name.endswith("app-update.yml") else _spans(f, text, "publish")
            for start, end in whole:
                for m in _URL_KEY.finditer(text, start, end):
                    http_feed(f, _line_of(text, m.start(2)), text, m.start(2), m.group(1), m.group(2),
                              "electron-builder")

        # Tauri
        for f in configs(_TAURI_NAMES):
            raw = read(f)
            if pragma_present(_PRAGMA, raw, dialect=comment_dialect_for(f)):
                continue
            text = _comment_free(f, raw)
            for start, end in _spans(f, text, "updater"):
                insecure = _TAURI_INSECURE.search(text, start, end)
                if insecure:
                    add(f, _line_of(text, insecure.start()), "high", "tauri-insecure-transport",
                        "Tauri updater accepts a plain-HTTP endpoint",
                        "`dangerousInsecureTransportProtocol: true` lets the updater use `http://` "
                        "endpoints, so the update feed can be read and replaced on the network.",
                        "Remove it and serve the endpoints over HTTPS.", _STANDARDS_HTTP)
                    continue  # one cause, one finding: the flag is what makes an http endpoint work
                for first, last in _bracket_values(text, _mask(f, text), "endpoints"):
                    if not start <= first < end:
                        continue
                    for um in _HTTP_URL.finditer(text, first, last):
                        quote = text[um.start() - 1:um.start()]
                        if _is_local(text, um.start(), quote if quote in ("'", '"') else ""):
                            continue
                        add(f, _line_of(text, um.start()), "medium", "tauri-http-endpoint",
                            "Tauri update endpoint is plain HTTP",
                            f"The endpoint `{um.group()}` is plain HTTP. A release build refuses it, so "
                            "installed apps stop getting updates, security fixes included; the setting "
                            "that would make it work removes the transport protection.",
                            "Serve the endpoint over HTTPS.", _STANDARDS_HTTP)

        # Sparkle
        for f in configs(_PLIST_NAMES):
            raw = read(f)
            if pragma_present(_PRAGMA, raw, dialect=comment_dialect_for(f)):
                continue
            text = _comment_free(f, raw)
            for m in _PLIST_FEED.finditer(text):
                http_feed(f, _line_of(text, m.start()), text, m.start(1), "<", m.group(1), "Sparkle")

        # `autoUpdater.allowDowngrade = true` in the main process (electron-updater's own setting)
        if "electron" in profile.features:
            for f in iter_files(root, _JS_SUFFIXES):
                if is_nonproduct_path(rel(root, f), profile.archive_segments):
                    continue
                raw = read(f)
                if "allowDowngrade" not in raw or not ("electron-updater" in raw or "autoUpdater" in raw):
                    continue
                if pragma_present(_PRAGMA, raw, dialect=comment_dialect_for(f)):
                    continue
                text = strip_js_comments(raw)
                for m in _DOWNGRADE_JS.finditer(text):
                    add(f, _line_of(text, m.start()), "medium", "downgrade-allowed",
                        "Updater is allowed to install an older version",
                        "`allowDowngrade = true` lets an attacker who can serve the feed push an older, "
                        "vulnerable build.", "Remove it, or enable it only for a deliberate rollback.",
                        _STANDARDS)
        return out
