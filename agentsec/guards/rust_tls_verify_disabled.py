"""Guard: Rust TLS certificate or hostname verification turned off.

    let client = reqwest::Client::builder().danger_accept_invalid_certs(true).build()?;

The Rust sibling of `tls-verify-disabled` (Python/JS), `go-tls-verify-disabled`, and the Java, PHP
and Ruby guards: a client that skips certificate or hostname checks trusts whatever answers, a
textbook man-in-the-middle setup (CWE-295, Improper Certificate Validation). Three rules, each HIGH:

  * **`danger-accept-invalid-certs`**: `.danger_accept_invalid_certs(true)`, the reqwest
    `ClientBuilder` and native-tls `TlsConnectorBuilder` method that accepts any certificate,
    expired, self-signed or for another host.
  * **`danger-accept-invalid-hostnames`**: `.danger_accept_invalid_hostnames(true)`, the same
    builders' method that accepts a valid certificate for the WRONG host.
  * **`rustls-noop-verifier`**: an `impl ServerCertVerifier for T` whose `verify_server_cert`
    can only succeed: its body returns `ServerCertVerified::assertion()` and has no `Err` and no
    `?`, so it checks nothing (the "NoVerifier" / "AcceptAll" pattern handed to
    `.dangerous().set_certificate_verifier(...)`). A verifier that pins a key or a fingerprint
    returns an error on mismatch, so it stays silent.

The `true` must be a literal: `.danger_accept_invalid_certs(config.insecure)` is an opt-in the
operator controls, and stays silent (an accepted gap, the same call the Go guard makes for a
non-literal). For the same reason a literal `true` inside an `if` block or `if` expression
(`if self.skip_tls_verify { builder.danger_accept_invalid_certs(true); }`, rust-imap's shape), a
match arm (a TLS mode the operator configures), or a test item (`#[cfg(test)]`,
`#[cfg(all(test, ...))]`, `#[test]`) is not reported. The prefixed spellings count: reqwest 0.12+'s
`tls_danger_accept_invalid_certs` and mysql_async's `with_danger_accept_invalid_certs`. Matching runs on comment- and string-blanked code (`strip_rust_comments(...,
strings="all")`), so a doc comment or a log line naming the method does not fire. Test, bench and
example targets are not scanned (`is_nonproduct_path`): a test client against a local self-signed
server is the common legitimate use.

**Suppress:** `// security: allow-rust-tls-verify-disabled` as a comment on the finding's line or
the line above it (a pragma inside a string does not count).
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    is_nonproduct_path,
    iter_files,
    pragma_line_set,
    read,
    rel,
    strip_rust_comments,
)

_STANDARDS = ["CWE-295"]
_PRAGMA = "security: allow-rust-tls-verify-disabled"

# `(?:\w+_)?` takes the prefixed spellings: reqwest 0.12+'s `tls_danger_accept_invalid_certs` and
# mysql_async's `with_danger_accept_invalid_certs` (both seen in a GitHub code search).
_INVALID_CERTS = re.compile(r"\.\s*(?:[A-Za-z]\w*_)?danger_accept_invalid_certs\s*\(\s*true\s*\)")
_INVALID_HOSTNAMES = re.compile(r"\.\s*(?:[A-Za-z]\w*_)?danger_accept_invalid_hostnames\s*\(\s*true\s*\)")
# The header of a block that makes the call conditional on something the operator controls: an
# `if` (statement or expression: `let b = if insecure {`, patela's shape), a match arm
# (`Mode::Prefer => {`, pg_doorman's sslmode semantics), or a test item compiled out of a release
# build (`#[cfg(test)]`, `#[cfg(all(test, feature = "x"))]`, `#[test]`, `#[tokio::test]`).
_GATED_HEADER = re.compile(r"\bif\b|=>|#\s*\[\s*(?:\w+\s*::\s*){0,3}test\s*[\](]")
# `#[cfg(<predicate>)]`: test-only when the predicate requires `test` (see `_cfg_requires_test`).
# `not(test)` is the opposite (a release-only item) and `any(test, ...)` can be compiled into a
# release build, so neither counts.
_CFG_ATTR = re.compile(r"#\s*\[\s*cfg\s*\((?P<pred>[^\]\n]{0,200})\)\s*\]")
_CFG_TOKEN = re.compile(r"""\s*(?:([A-Za-z_]\w*)|("(?:[^"\\]|\\.)*")|([(),=]))""")
_ERR_CALL = re.compile(r"\bErr\s*\(")

# A parsed cfg predicate: (name, children). Leaves are ("test", []) or ("other", []) (any other
# option, `feature = "x"`, or an unknown function); combinators are "all", "any" and "not".
_Cfg = tuple[str, list["_Cfg"]]


def _parse_cfg(pred: str) -> _Cfg | None:
    """Parse a cfg predicate, or None when it does not parse (cut by the length cap, unbalanced)."""
    tokens: list[str] = []
    pos = 0
    while pos < len(pred):
        m = _CFG_TOKEN.match(pred, pos)
        if m is None or m.end() == pos:
            if pred[pos:].strip():
                return None
            break
        tokens.append(m.group(0).strip())
        pos = m.end()
    i = 0

    def expr() -> _Cfg | None:
        nonlocal i
        if i >= len(tokens) or not (tokens[i][0].isalpha() or tokens[i][0] == "_"):
            return None
        name = tokens[i]
        i += 1
        if i < len(tokens) and tokens[i] == "=":  # `feature = "x"`
            if i + 1 >= len(tokens) or not tokens[i + 1].startswith('"'):
                return None
            i += 2
            return ("other", [])
        if i < len(tokens) and tokens[i] == "(":
            i += 1
            children: list[_Cfg] = []
            while i < len(tokens) and tokens[i] != ")":
                child = expr()
                if child is None:
                    return None
                children.append(child)
                if i < len(tokens) and tokens[i] == ",":
                    i += 1
            if i >= len(tokens):
                return None
            i += 1  # the `)`
            return (name, children) if name in ("all", "any", "not") else ("other", [])
        return ("test", []) if name == "test" else ("other", [])

    tree = expr()
    return tree if tree is not None and i == len(tokens) else None


def _satisfiable(node: _Cfg, want: bool) -> bool:
    """Whether the predicate can evaluate to `want` in a build WITHOUT `test`: the `test` leaf is
    false, every other option is free. Repeated options are treated as independent, which can only
    over-report satisfiable, so the error is toward "not test-only" and the finding stays."""
    op, children = node
    if op == "test":
        return not want
    if op == "not":
        return len(children) == 1 and _satisfiable(children[0], not want)
    if op == "all":  # true needs every child true; false needs one child false
        return all(_satisfiable(c, True) for c in children) if want else any(_satisfiable(c, False) for c in children)
    if op == "any":  # true needs one child true; false needs every child false
        return any(_satisfiable(c, True) for c in children) if want else all(_satisfiable(c, False) for c in children)
    return True  # any other option or `feature = "x"`: free


def _cfg_requires_test(pred: str) -> bool:
    """True when an item under `#[cfg(pred)]` is compiled only in a test build: the predicate cannot
    be true without `test`. `all(unix, any(test, feature = "x"))` and `not(all(not(test), unix))`
    (`test || !unix`) are NOT test-only; `not(not(test))` is. A predicate that does not parse is not
    test-only, so the finding stays (the safe direction)."""
    tree = _parse_cfg(pred)
    return tree is not None and not _satisfiable(tree, True)


def _header_gated(header: str) -> bool:
    if _GATED_HEADER.search(header):
        return True
    return any(_cfg_requires_test(m.group("pred")) for m in _CFG_ATTR.finditer(header))
_VERIFIER_IMPL = re.compile(r"\bimpl\b[^{;]{0,200}?\bServerCertVerifier\s+for\b")
_VERIFY_FN = re.compile(r"\bfn\s+verify_server_cert\b")
_ASSERTION = re.compile(r"\bServerCertVerified\s*::\s*assertion\s*\(")


def _gated_offsets(code: str, offsets: list[int]) -> set[int]:
    """The subset of `offsets` that sit inside an `if` block or a `#[cfg(test)]` item: one pass
    keeping the header text of every open `{`."""
    want = sorted(set(offsets))
    gated: set[int] = set()
    stack: list[bool] = []  # per open block: is it (or an enclosing one) gated
    header_start = 0
    k = 0
    for i, c in enumerate(code):
        while k < len(want) and want[k] == i:
            if stack and stack[-1]:
                gated.add(i)
            k += 1
        if k >= len(want):
            break
        if c == "{":
            header = code[header_start:i]
            stack.append(_header_gated(header) or bool(stack and stack[-1]))
            header_start = i + 1
        elif c == "}":
            if stack:
                stack.pop()
            header_start = i + 1
        elif c == ";":
            header_start = i + 1
    return gated


def _body(code: str, start: int) -> tuple[int, int] | None:
    """`(open, close)` offsets of the first `{ ... }` block at or after `start`, brace-matched on
    comment- and string-blanked code; None if it never closes."""
    i = code.find("{", start)
    if i < 0:
        return None
    depth = 0
    for j in range(i, len(code)):
        c = code[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i, j
    return None


def _noop_verifier_lines(code: str) -> list[int]:
    """1-based lines of each `fn verify_server_cert` inside an `impl ServerCertVerifier for T`
    whose body can only return `ServerCertVerified::assertion()`."""
    lines: list[int] = []
    impls = list(_VERIFIER_IMPL.finditer(code))
    # A verifier inside a test-only item is exempt, the same as the call rules.
    gated = _gated_offsets(code, [m.start() for m in impls])
    for impl in impls:
        # The impl's own attributes sit in its header, before its `{`: `#[cfg(test)] impl ... for`.
        lead = max(code.rfind(c, 0, impl.start()) for c in ";{}") + 1
        if impl.start() in gated or _header_gated(code[lead:impl.start()]):
            continue
        block = _body(code, impl.end())
        if block is None:
            continue
        impl_body = code[block[0] : block[1]]
        fn = _VERIFY_FN.search(impl_body)
        if fn is None:
            continue
        fn_start = block[0] + fn.start()
        fn_block = _body(code, block[0] + fn.end())
        if fn_block is None:
            continue
        body = code[fn_block[0] : fn_block[1]]
        if _ASSERTION.search(body) and not _ERR_CALL.search(body) and "?" not in body:
            lines.append(code.count("\n", 0, fn_start) + 1)
    return lines


class RustTlsVerifyDisabledGuard(Guard):
    id = "rust-tls-verify-disabled"
    title = "TLS certificate verification disabled (Rust)"
    area = "Crypto & TLS"

    # rust_tls.rs: a reqwest client built with danger_accept_invalid_certs(true) ->
    # rust-tls-verify-disabled/danger-accept-invalid-certs.
    canary_plant = CanaryPlant(
        files={
            "rust_tls.rs": (
                "fn client() -> reqwest::Client {\n"
                "    reqwest::Client::builder()\n"
                "        .danger_accept_invalid_certs(true)\n"
                "        .build()\n"
                "        .unwrap()\n"
                "}\n"
            ),
        },
        expects=frozenset({"rust-tls-verify-disabled/danger-accept-invalid-certs"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "rust" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".rs",)):
            r = rel(root, f)
            if is_nonproduct_path(r, profile.archive_segments):
                continue
            text = read(f)
            code = strip_rust_comments(text, strings="all")
            pragmas = pragma_line_set(_PRAGMA, text, dialect="rust")
            hits: list[tuple[int, str]] = []
            calls = [
                (m.start(), slug)
                for rx, slug in ((_INVALID_CERTS, "danger-accept-invalid-certs"),
                                 (_INVALID_HOSTNAMES, "danger-accept-invalid-hostnames"))
                for m in rx.finditer(code)
            ]
            gated = _gated_offsets(code, [at for at, _ in calls])
            for at, slug in calls:
                if at not in gated:
                    hits.append((code.count("\n", 0, at) + 1, slug))
            hits.extend((line, "rustls-noop-verifier") for line in _noop_verifier_lines(code))
            for line, slug in sorted(set(hits)):
                if line in pragmas or line - 1 in pragmas:
                    continue
                out.append(self._finding(r, line, slug))
        return out

    def _finding(self, r: str, line: int, slug: str) -> Finding:
        what = {
            "danger-accept-invalid-certs": (
                "`.danger_accept_invalid_certs(true)` makes this client accept ANY certificate: "
                "self-signed, expired, or issued for another host."
            ),
            "danger-accept-invalid-hostnames": (
                "`.danger_accept_invalid_hostnames(true)` makes this client accept a valid "
                "certificate issued for a DIFFERENT host."
            ),
            "rustls-noop-verifier": (
                "This rustls `ServerCertVerifier` returns `ServerCertVerified::assertion()` with no "
                "error path, so it accepts every certificate it is shown."
            ),
        }[slug]
        return Finding(
            check_id=self.id,
            severity="high",
            title=self.title,
            location=f"{r}:{line}",
            message=(
                f"{what} Anyone on the network path (a hostile Wi-Fi, a compromised proxy, a "
                "poisoned DNS answer) can impersonate the server and read or change every request, "
                "API keys and tokens included."
            ),
            remediation=(
                "Remove the override and let the default verifier run. For a private CA, add its "
                "root with `add_root_certificate(...)` (reqwest/native-tls) or a `RootCertStore` "
                "(rustls) instead of turning verification off. If a local test server needs it, "
                "gate it behind `#[cfg(test)]` or a debug-only flag."
            ),
            rule=f"rust-tls-verify-disabled/{slug}",
            standards=list(_STANDARDS),
        )
