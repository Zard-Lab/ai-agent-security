from __future__ import annotations

from agentsec.findings import _is_review_finding
from agentsec.guards.saml_signature_validation_disabled import SamlSignatureValidationDisabledGuard
from tests.guards._common import *  # noqa: F401,F403

_RULE = "saml-signature-validation-disabled/"


def _run(tmp_path: Path, name: str, body: str, languages: set[str] | None = None) -> list:
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body, encoding="utf-8")
    profile = mkprofile(tmp_path, features=languages or {"python"})
    return SamlSignatureValidationDisabledGuard().run(tmp_path, profile)


def _rules(findings: list) -> set[str]:
    return {f.rule for f in findings}


def test_python3_saml_strict_false_fires_high(tmp_path: Path) -> None:
    out = _run(tmp_path, "saml/settings.py", "SAML = {'strict': False, 'sp': {'entityId': 'x'}}\n")
    assert _rules(out) == {_RULE + "strict-mode-off"}
    assert out[0].severity == "high"
    assert "CWE-347" in out[0].standards


def test_strict_false_json_and_java_properties_fire(tmp_path: Path) -> None:
    out = _run(tmp_path, "saml/settings.json", '{"strict": false, "sp": {"entityId": "x"}}\n')
    assert _rules(out) == {_RULE + "strict-mode-off"}
    out = _run(tmp_path / "j", "onelogin.saml.properties", "onelogin.saml2.strict = false\n")
    assert _rules(out) == {_RULE + "strict-mode-off"}


def test_pysaml2_both_off_fires_high(tmp_path: Path) -> None:
    out = _run(
        tmp_path,
        "saml_conf.py",
        "CONF = {'service': {'sp': {'want_response_signed': False, 'want_assertions_signed': False}}}\n",
    )
    assert _rules(out) == {_RULE + "signatures-not-required"}
    assert out[0].severity == "high"


def test_pysaml2_kwargs_and_assignment_aliases_fire(tmp_path: Path) -> None:
    # Bypass shapes: keyword arguments and subscript assignment instead of a dict literal.
    body = (
        "import saml2\n"
        "cfg = {}\n"
        "cfg['sp'] = {}\n"
        "cfg['sp']['want_response_signed'] = False\n"
        "cfg['sp']['want_assertions_signed'] = False\n"
    )
    assert _rules(_run(tmp_path, "settings.py", body)) == {_RULE + "signatures-not-required"}


def test_pysaml2_response_off_assertion_unset_is_medium_surfacing(tmp_path: Path) -> None:
    out = _run(tmp_path, "saml_conf.py", "CONF = {'sp': {'want_response_signed': False}}  # saml2\n")
    assert _rules(out) == {_RULE + "signature-requirement-partial"}
    assert out[0].severity == "medium"
    assert _is_review_finding(out[0])


def test_strict_rule_is_proven_not_review(tmp_path: Path) -> None:
    out = _run(tmp_path, "saml/settings.py", "S = {'strict': False, 'idp': {'entityId': 'x'}}\n")
    assert not _is_review_finding(out[0])


def test_node_saml_both_off_is_medium_surfacing(tmp_path: Path) -> None:
    body = (
        "const { Strategy } = require('@node-saml/passport-saml');\n"
        "new Strategy({ cert: process.env.IDP_CERT, wantAssertionsSigned: false, "
        "wantAuthnResponseSigned: false }, verify);\n"
    )
    out = _run(tmp_path, "auth.js", body, {"javascript"})
    assert _rules(out) == {_RULE + "signatures-optional"}
    assert _is_review_finding(out[0])


def test_ruby_symbol_hash_rocket_fires(tmp_path: Path) -> None:
    body = (
        "# saml settings\n"
        "settings.security[:want_assertions_signed] = false\n"
        "settings.security[:want_messages_signed] = false\n"
    )
    assert _rules(_run(tmp_path, "config/saml.rb", body, {"ruby"})) == {_RULE + "signatures-optional"}


def test_node_strategy_without_cert_fires(tmp_path: Path) -> None:
    body = (
        "import { Strategy } from '@node-saml/passport-saml';\n"
        "passport.use(new Strategy({ entryPoint: 'https://idp/sso', issuer: 'app' }, verify));\n"
    )
    out = _run(tmp_path, "auth.ts", body, {"typescript"})
    assert _rules(out) == {_RULE + "idp-cert-missing"}


def test_node_strategy_with_cert_spread_or_callback_is_silent(tmp_path: Path) -> None:
    for i, opts in enumerate((
        "{ idpCert: fs.readFileSync('idp.pem', 'utf8'), issuer: 'app' }",
        "{ ...samlOptions }",
        "{ cert, issuer: 'app' }",
    )):
        body = f"import {{ Strategy }} from '@node-saml/passport-saml';\nnew Strategy({opts}, verify);\n"
        assert _run(tmp_path / str(i), "auth.ts", body, {"typescript"}) == []


# --- FP bait: every one of these must stay silent -----------------------------------------------
def test_signed_true_is_silent(tmp_path: Path) -> None:
    body = "CONF = {'sp': {'want_response_signed': True, 'want_assertions_signed': True}}  # saml\n"
    assert _run(tmp_path, "saml_conf.py", body) == []


def test_message_level_signature_only_is_silent(tmp_path: Path) -> None:
    body = (
        "SAML = {'strict': True, 'security': {'wantAssertionsSigned': False, "
        "'wantMessagesSigned': True}, 'sp': {'entityId': 'x'}}\n"
    )
    assert _run(tmp_path, "saml/settings.py", body) == []


def test_assertions_off_alone_with_response_required_is_silent(tmp_path: Path) -> None:
    body = "CONF = {'sp': {'want_response_signed': True, 'want_assertions_signed': False}}  # saml2\n"
    assert _run(tmp_path, "saml_conf.py", body) == []


def test_test_and_example_paths_are_silent(tmp_path: Path) -> None:
    body = "SAML = {'strict': False, 'sp': {'entityId': 'x'}}\n"
    assert _run(tmp_path, "tests/saml_settings.py", body) == []
    assert _run(tmp_path / "e", "examples/saml/settings.py", body) == []


def test_comment_and_docstring_are_silent(tmp_path: Path) -> None:
    body = (
        '"""SAML settings. Never set `"strict": False` or want_assertions_signed=False."""\n'
        "# 'strict': False  (saml) want_response_signed=False\n"
        "SAML = {'strict': True, 'sp': {'entityId': 'x'}}\n"
    )
    assert _run(tmp_path, "saml/settings.py", body) == []


def test_strict_false_without_saml_in_file_is_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "cfg.py", "OPTS = {'strict': False}\n") == []
    # A bare strict flag in a SAML-named file but with no toolkit context is not python3-saml config.
    assert _run(tmp_path / "b", "saml_notes.py", "OPTS = {'strict': False}\n") == []


def test_pragma_silences_file_and_string_pragma_does_not(tmp_path: Path) -> None:
    body = "SAML = {'strict': False, 'sp': {'entityId': 'x'}}\n"
    assert _run(tmp_path, "saml/s.py", "# security: allow-saml-signature-optional\n" + body) == []
    quoted = "NOTE = 'security: allow-saml-signature-optional'\n" + body
    assert len(_run(tmp_path / "q", "saml/s.py", quoted)) == 1


def test_applies_gate(tmp_path: Path) -> None:
    g = SamlSignatureValidationDisabledGuard()
    assert g.applies(mkprofile(tmp_path, features={"python"}))
    assert not g.applies(mkprofile(tmp_path, features={"go"}))
