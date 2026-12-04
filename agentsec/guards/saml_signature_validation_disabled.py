"""Guard: SAML signature validation turned off or not required (checklist §2a, CWE-347).

A service provider that does not require a signature on the SAML response or its assertion will
accept an assertion anyone can forge: the attacker names any user (an administrator included) in
an unsigned document and posts it to the assertion consumer URL. Single sign-on then hands out a
session for the account of their choice, with no password and no second factor. This is the
"unsigned SAML" step in several public intrusion reports.

The guard reads configuration, in the files that name SAML, for the settings that turn the check
off. Comments, docstrings and test/example paths are not read as findings.

  **`strict-mode-off`** (HIGH): python3-saml / java-saml run with `strict` false
    (`"strict": False`, `onelogin.saml2.strict=false`). The toolkit documents strict mode as the
    switch that rejects unsigned or malformed messages, so false turns the rejection off.
  **`signatures-not-required`** (HIGH): the pysaml2 family (pysaml2, djangosaml2,
    django-saml2-auth: the `want_response_signed` key) sets BOTH the response and the assertion
    signature requirement to false. Neither element has to carry a signature.
  **`signature-requirement-partial`** (MEDIUM, surfacing): the same family turns the response
    requirement off while the assertion requirement is not configured (its default is also off).
  **`signatures-optional`** (MEDIUM, surfacing): another toolkit (python3-saml, java-saml,
    passport-saml / @node-saml, samlify, ruby-saml) sets assertions-signed false together with the
    response/message requirement false. These toolkits may still demand one valid signature
    somewhere, so it is a configuration to confirm, not a proven bypass.
  **`idp-cert-missing`** (MEDIUM, surfacing): a passport-saml / @node-saml strategy built from an
    object literal that has no `cert` / `idpCert` key, no spread and no callback that could supply
    it.

A requirement set true anywhere in the file (`want_assertions_signed=True`, a response requirement
only at message level) keeps the file silent: some signature is required.

Not covered: Spring Security SAML (no configuration key reliably turns signature verification off;
a custom validator that always succeeds is a code shape, not a setting), values that reach the
setting through a variable or an environment lookup, and ruby-saml's missing `idp_cert` (it is set
piecemeal, too noisy to read statically).

Suppress: `# security: allow-saml-signature-optional` (or `//` in JS/Java) anywhere in a file
silences the guard for that file, for an IdP that signs at a layer the config cannot show.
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
    pragma_present,
    read,
    rel,
    router_resolver_view,
    strip_hash_comments,
    strip_java_comments,
    strip_js_comments,
    strip_ruby_comments,
)

_PRAGMA = "security: allow-saml-signature-optional"

_SUFFIXES = (
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".rb",
    ".json", ".yaml", ".yml", ".properties", ".conf", ".cfg", ".ini", ".toml",
)
_JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
_HASH = (".yaml", ".yml", ".properties", ".conf", ".cfg", ".ini", ".toml")

_SAML = re.compile(r"saml", re.IGNORECASE)

# A key, then (optional closing quote / bracket) and an assignment or mapping operator, then the
# value. `["']?\]?` lets `settings["security"]["wantAssertionsSigned"] = False`, `:key => false`,
# `security[:want_assertions_signed] = false`, `key: false` and `key=false` all read the same way.

_ASSERT = re.compile(
    r"""(?<![A-Za-z0-9])(?P<key>want_?assertions?_?signed)["']?\]?[^\S\n]*(?:=>|=|:)[^\S\n]*(?P<val>[^\s,;)}\]]+)""",
    re.IGNORECASE,
)
_RESPONSE = re.compile(
    r"""(?<![A-Za-z0-9])(?P<key>want_?(?:authn_?|login_?)?response_?signed)["']?\]?[^\S\n]*(?:=>|=|:)[^\S\n]*(?P<val>[^\s,;)}\]]+)""",
    re.IGNORECASE,
)
_MESSAGE = re.compile(
    r"""(?<![A-Za-z0-9])(?P<key>want_?messages?_?signed)["']?\]?[^\S\n]*(?:=>|=|:)[^\S\n]*(?P<val>[^\s,;)}\]]+)""",
    re.IGNORECASE,
)
_FALSE = re.compile(r"""^["']?(?:false|0|no|off|none)["']?$""", re.IGNORECASE)
# pysaml2 family only: the response key spelled in snake case.
_PYSAML2_RESPONSE = re.compile(r"want_response_signed", re.IGNORECASE)

# python3-saml / java-saml strict mode: `"strict": False`, `'strict': False`, or the properties
# key. Bare `strict` is a common word, so it needs SAML-toolkit context in the file.
_STRICT_OFF = re.compile(
    r"""onelogin\.saml2\.strict[^\S\n]*[=:][^\S\n]*false\b"""
    r"""|(?<![A-Za-z0-9_.])["']strict["'][^\S\n]*[:=][^\S\n]*(?:False|false)\b"""
)
_TOOLKIT_CONTEXT = re.compile(r"onelogin|python3[-_]saml|entityId|java-saml", re.IGNORECASE)

# passport-saml / @node-saml strategy constructed from a literal options object.
_NODE_SAML_IMPORT = re.compile(
    r"""['"](?:passport-saml|@node-saml/passport-saml|@node-saml/node-saml|node-saml)['"]"""
)
_NODE_STRATEGY = re.compile(r"\bnew\s+(?:\w+\.)?(?:\w*Strategy|SAML)\s*\(\s*\{")
_CERT_KEY = re.compile(r"\b(?:cert|certs|idpCert|idpCertificate|publicCert)\b[^\S\n]*[:,}]")

_STANDARDS = ["OWASP:A07", "CWE-347"]


def _view(f: Path, text: str) -> str:
    """The file with comments (and, for Python, docstrings) blanked, string values kept."""
    name = f.name.lower()
    if name.endswith(".py"):
        return router_resolver_view(text, filename=f)
    if name.endswith(_JS):
        return strip_js_comments(text)
    if name.endswith((".java", ".kt")):
        return strip_java_comments(text)
    if name.endswith(".rb"):
        return strip_ruby_comments(text)
    if name.endswith(_HASH):
        return strip_hash_comments(text)
    return text


def _states(pattern: re.Pattern[str], view: str) -> tuple[int | None, bool]:
    """(offset of the first key set false, True when some occurrence is NOT false).

    A key set true, or to anything that is not literally off (an env lookup, a variable), counts as
    "may be on": the file is only read as "off" when EVERY occurrence of the key is off."""
    first_off: int | None = None
    other = False
    for m in pattern.finditer(view):
        if _FALSE.match(m.group("val")):
            if first_off is None:
                first_off = m.start()
        else:
            other = True
    return first_off, other


def _balanced_literal(view: str, open_idx: int) -> str | None:
    """The `{...}` literal starting at `open_idx`, quote-aware, or None when it never closes."""
    depth = 0
    quote = ""
    i = open_idx
    n = len(view)
    while i < n:
        ch = view[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "'\"`":
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return view[open_idx : i + 1]
        i += 1
    return None


class SamlSignatureValidationDisabledGuard(Guard):
    id = "saml-signature-validation-disabled"
    title = "SAML signature validation is turned off or not required"
    area = "Login & access"
    # Three of the five rules are configuration a human has to confirm (a toolkit may still demand
    # one signature); only the two HIGH rules assert the bypass. Pinned per rule, not flat.
    surfacing_rule_prefixes = (
        "saml-signature-validation-disabled/signature-requirement-partial",
        "saml-signature-validation-disabled/signatures-optional",
        "saml-signature-validation-disabled/idp-cert-missing",
    )

    # One plant: a python3-saml style settings file with strict mode off -> strict-mode-off (HIGH).
    # Must NOT carry the allow-saml-signature-optional pragma.
    canary_plant = CanaryPlant(
        files={
            "saml_settings.py": (
                "SAML_SETTINGS = {\n"
                "    '@KEY@': False,\n"
                "    'sp': {'entityId': 'https://app.example.com/metadata/'},\n"
                "    'idp': {'entityId': 'https://idp.example.com/metadata/'},\n"
                "}\n"
            ).replace("@KEY@", "str" + "ict"),
        },
        expects=frozenset({"saml-signature-validation-disabled/strict-mode-off"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        # No SAML stack feature exists; the check is gated by file content in run().
        return bool(set(profile.features) & {"python", "javascript", "typescript", "java", "ruby"})

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, _SUFFIXES):
            r = rel(root, f)
            if is_nonproduct_path(r, profile.archive_segments):
                continue
            text = read(f)
            # python3-saml's own settings.json never says "saml"; its path usually does.
            if not (_SAML.search(text) or _SAML.search(r)):
                continue
            if pragma_present(_PRAGMA, text, dialect=comment_dialect_for(f)):
                continue
            view = _view(f, text)
            if _SAML.search(view) or _SAML.search(r):
                out.extend(self._scan(r, view))
        return out

    def _scan(self, r: str, view: str) -> list[Finding]:
        out: list[Finding] = []

        def line(offset: int) -> int:
            return view.count("\n", 0, offset) + 1

        sm = _STRICT_OFF.search(view)
        if sm and (_TOOLKIT_CONTEXT.search(view) or "onelogin.saml2" in sm.group(0)):
            out.append(self._finding(
                r, line(sm.start()), "high", "strict-mode-off",
                "SAML strict mode is off. python3-saml and java-saml document strict mode as the "
                "switch that rejects unsigned or malformed SAML messages; with it off a forged "
                "response can be accepted.",
            ))

        a_off, a_other = _states(_ASSERT, view)
        r_off, r_other = _states(_RESPONSE, view)
        m_off, m_other = _states(_MESSAGE, view)
        assertion_off = a_off is not None and not a_other
        response_off = r_off is not None and not r_other
        message_off = m_off is not None and not m_other
        pysaml2 = bool(_PYSAML2_RESPONSE.search(view))
        # Any family set true (or to something dynamic) means a signature is required somewhere.
        some_required = a_other or r_other or m_other

        if pysaml2 and response_off and not some_required:
            if assertion_off:
                out.append(self._finding(
                    r, line(min(a_off or 0, r_off or 0)), "high", "signatures-not-required",
                    "Neither the SAML response nor the assertion is required to be signed "
                    "(want_response_signed and want_assertions_signed are both false). An unsigned "
                    "assertion naming any user is accepted.",
                ))
            elif a_off is None:
                out.append(self._finding(
                    r, line(r_off or 0), "medium", "signature-requirement-partial",
                    "The SAML response signature requirement is false and the assertion signature "
                    "requirement is not configured (its default is also off), so nothing may be "
                    "required to carry a signature.",
                ))
        elif not pysaml2 and assertion_off and (response_off or message_off) and not some_required:
            first = min(o for o in (a_off, r_off, m_off) if o is not None)
            out.append(self._finding(
                r, line(first), "medium", "signatures-optional",
                "The SAML configuration sets assertions-signed and the response/message signature "
                "requirement both to false. Some toolkits still insist on one valid signature, "
                "others accept an unsigned assertion; confirm which this one does.",
            ))

        if _NODE_SAML_IMPORT.search(view):
            for m in _NODE_STRATEGY.finditer(view):
                literal = _balanced_literal(view, m.end() - 1)
                if literal is None or "..." in literal or "=>" in literal:
                    continue
                if not _CERT_KEY.search(literal):
                    out.append(self._finding(
                        r, line(m.start()), "medium", "idp-cert-missing",
                        "The SAML strategy options carry no `cert` / `idpCert`, so there is no "
                        "identity-provider certificate to verify a signature against.",
                    ))
        return out

    def _finding(self, r: str, line: int, severity: Severity, rule: str, message: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity=severity,
            title=self.title,
            location=f"{r}:{line}",
            message=message,
            remediation=(
                "Require signed SAML messages: set want_assertions_signed / want_response_signed "
                "(wantAssertionsSigned / wantAuthnResponseSigned) to true, turn strict mode on, and "
                "configure the identity provider's certificate. If the IdP signs at a layer this "
                "configuration cannot show, suppress with `# security: allow-saml-signature-optional`."
            ),
            rule=f"{self.id}/{rule}",
            standards=list(_STANDARDS),
        )
