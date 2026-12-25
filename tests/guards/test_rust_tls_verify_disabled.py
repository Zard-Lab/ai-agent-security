from __future__ import annotations

import pytest

from agentsec.guards.rust_tls_verify_disabled import RustTlsVerifyDisabledGuard
from tests.guards._common import *  # noqa: F401,F403

_CERTS = "rust-tls-verify-disabled/danger-accept-invalid-certs"
_HOSTS = "rust-tls-verify-disabled/danger-accept-invalid-hostnames"
_NOOP = "rust-tls-verify-disabled/rustls-noop-verifier"


def _run(tmp_path: Path, files: dict[str, str]) -> list[Finding]:
    for name, body in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return RustTlsVerifyDisabledGuard().run(tmp_path, mkprofile(tmp_path, features={"rust"}))


def _rules(out: list[Finding]) -> list[str]:
    return [f.rule for f in out]


@pytest.mark.parametrize(("src", "rule"), [
    ("let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build()?;\n", _CERTS),
    ("let c = reqwest::Client::builder()\n    .danger_accept_invalid_certs( true )\n    .build()?;\n", _CERTS),
    ("let t = native_tls::TlsConnector::builder().danger_accept_invalid_hostnames(true).build()?;\n", _HOSTS),
])
def test_danger_methods_with_a_literal_true_fire(tmp_path: Path, src: str, rule: str) -> None:
    out = _run(tmp_path, {"src/net.rs": src})
    assert _rules(out) == [rule] and out[0].severity == "high"


def test_finding_anchors_on_the_method_line(tmp_path: Path) -> None:
    src = "fn c() {\n    let b = reqwest::Client::builder()\n        .danger_accept_invalid_certs(true);\n}\n"
    out = _run(tmp_path, {"src/net.rs": src})
    assert [f.location.replace("\\", "/") for f in out] == ["src/net.rs:3"]


@pytest.mark.parametrize("src", [
    # FP-bait: false, an operator-controlled value, and the method named in a comment or a string.
    "let c = reqwest::Client::builder().danger_accept_invalid_certs(false).build()?;\n",
    "let c = reqwest::Client::builder().danger_accept_invalid_certs(cfg.insecure_tls).build()?;\n",
    "// never call .danger_accept_invalid_certs(true) in production\nfn f() {}\n",
    'const HELP: &str = "pass --insecure to call danger_accept_invalid_certs(true)";\n',
    "let c = reqwest::Client::builder().add_root_certificate(ca).build()?;\n",
])
def test_safe_or_configurable_builders_are_silent(tmp_path: Path, src: str) -> None:
    assert _run(tmp_path, {"src/net.rs": src}) == []


_NOOP_VERIFIER = """use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};

#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
}
"""


def test_rustls_noop_verifier_fires(tmp_path: Path) -> None:
    out = _run(tmp_path, {"src/tls.rs": _NOOP_VERIFIER})
    assert _rules(out) == [_NOOP] and out[0].location.replace("\\", "/") == "src/tls.rs:7"


@pytest.mark.parametrize("body", [
    # FP-bait: a pinning verifier that can fail, by Err or by `?`.
    "        if end_entity.as_ref() != PINNED { return Err(rustls::Error::General(\"pin\".into())); }\n"
    "        Ok(ServerCertVerified::assertion())\n",
    "        self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;\n"
    "        Ok(ServerCertVerified::assertion())\n",
])
def test_a_verifier_with_an_error_path_is_silent(tmp_path: Path, body: str) -> None:
    src = _NOOP_VERIFIER.replace("        Ok(ServerCertVerified::assertion())\n", body)
    assert _run(tmp_path, {"src/tls.rs": src}) == []


def test_test_and_example_targets_are_not_scanned(tmp_path: Path) -> None:
    src = "let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build()?;\n"
    assert _run(tmp_path, {"tests/it.rs": src, "examples/demo.rs": src}) == []


def test_pragma_on_the_line_or_above_silences(tmp_path: Path) -> None:
    same = "let c = b.danger_accept_invalid_certs(true); // security: allow-rust-tls-verify-disabled\n"
    above = "// security: allow-rust-tls-verify-disabled (local dev proxy)\nlet c = b.danger_accept_invalid_certs(true);\n"
    assert _run(tmp_path, {"src/a.rs": same, "src/b.rs": above}) == []


def test_pragma_in_a_string_does_not_silence(tmp_path: Path) -> None:
    src = 'let n = "// security: allow-rust-tls-verify-disabled"; let c = b.danger_accept_invalid_certs(true);\n'
    assert _rules(_run(tmp_path, {"src/a.rs": src})) == [_CERTS]


def test_applies_only_with_rust() -> None:
    assert RustTlsVerifyDisabledGuard().applies(mkprofile(Path("."), features={"rust"}))
    assert not RustTlsVerifyDisabledGuard().applies(mkprofile(Path("."), features={"go"}))


@pytest.mark.parametrize(("src", "rule"), [
    ("let c = reqwest::Client::builder().tls_danger_accept_invalid_certs(true).build()?;\n", _CERTS),
    ("let c = b.tls_danger_accept_invalid_hostnames(true);\n", _HOSTS),
    ("let o = SslOpts::default().with_danger_accept_invalid_certs(true);\n", _CERTS),
])
def test_prefixed_spellings_fire(tmp_path: Path, src: str, rule: str) -> None:
    assert _rules(_run(tmp_path, {"src/net.rs": src})) == [rule]


@pytest.mark.parametrize("src", [
    # FP-bait: an operator opt-in (rust-imap's and rsspls's shape) and a test module inside src/.
    "fn b(&self) {\n    let mut builder = NativeTlsConnector::builder();\n    if self.skip_tls_verify {\n"
    "        builder.danger_accept_invalid_certs(true);\n    }\n}\n",
    "fn b(cfg: &Cfg) {\n    if cfg.verify {\n        x();\n    } else if cfg.insecure {\n"
    "        c = c.danger_accept_invalid_certs(true);\n    }\n}\n",
    "#[cfg(test)]\nmod tests {\n    fn t() {\n        let c = b.danger_accept_invalid_certs(true);\n    }\n}\n",
])
def test_gated_or_test_only_calls_are_silent(tmp_path: Path, src: str) -> None:
    assert _run(tmp_path, {"src/net.rs": src}) == []


def test_an_unconditional_call_beside_a_gated_one_still_fires(tmp_path: Path) -> None:
    src = (
        "fn a(insecure: bool) {\n    if insecure {\n        b.danger_accept_invalid_certs(true);\n    }\n}\n"
        "fn open_url() {\n    reqwest::Client::builder().danger_accept_invalid_certs(true);\n}\n"
    )
    out = _run(tmp_path, {"src/net.rs": src})
    assert [f.location.replace("\\", "/") for f in out] == ["src/net.rs:7"]


@pytest.mark.parametrize("src", [
    # patela's `if` expression, pg_doorman's match on a configured sslmode, and a feature-gated test module.
    "fn b(insecure: bool) {\n    let builder = if insecure {\n        builder.danger_accept_invalid_certs(true)\n"
    "    } else {\n        builder\n    };\n}\n",
    "fn b(mode: Mode) {\n    match mode {\n        Mode::Allow | Mode::Prefer => {\n"
    "            builder.danger_accept_invalid_certs(true);\n        }\n        _ => {}\n    }\n}\n",
    '#[cfg(all(test, feature = "runtime-smol"))]\nmod tests {\n    #[test]\n    fn t() {\n'
    "        let c = TlsConnector::new().danger_accept_invalid_certs(true);\n    }\n}\n",
    "#[tokio::test]\nasync fn t() {\n    let c = reqwest::Client::builder().danger_accept_invalid_certs(true);\n}\n",
])
def test_if_expressions_match_arms_and_test_items_are_gated(tmp_path: Path, src: str) -> None:
    assert _run(tmp_path, {"src/net.rs": src}) == []


def test_a_call_in_a_match_scrutinee_is_not_gated(tmp_path: Path) -> None:
    # sapcc's shape: the builder is the thing being matched on, not an arm the operator selects.
    src = "fn f() {\n    let c = match Client::builder().danger_accept_invalid_certs(true).build() {\n" \
          "        Ok(c) => c,\n        Err(e) => panic!(),\n    };\n}\n"
    assert _rules(_run(tmp_path, {"src/net.rs": src})) == [_CERTS]


# -- cfg predicates: only a test-only item is exempt ---------------------------------------

_CALL = "    reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap()\n"


@pytest.mark.parametrize("attr", [
    "#[cfg(not(test))]",                       # release-only: the opposite of a test item
    "#[cfg(any(test, feature = \"insecure\"))]",  # can be compiled into a release build
    "#[cfg(feature = \"x\")]",
    # nested: a production build can still compile these, so `test` inside them is not test-only
    "#[cfg(all(unix, any(test, feature = \"x\")))]",
    "#[cfg(all(any(test, feature = \"x\"), unix))]",
    "#[cfg(all(feature = \"x\", any(test, debug_assertions)))]",
    "#[cfg(all(not(any(test, feature = \"x\")), unix))]",
    "#[cfg(all(not(all(test, unix)), unix))]",
    "#[cfg(all(unix, not(test)))]",
    # `not` over a not-test subtree: `not(all(not(test), unix))` is `test || !unix`, a Windows release
    "#[cfg(not(all(not(test), unix)))]",
    "#[cfg(not(all(not(test), feature = \"x\")))]",
    "#[cfg(not(all(feature = \"x\", not(test))))]",
    # a predicate that does not parse is not test-only, so the finding stays
    "#[cfg(all(test, target_os = ))]",
])
def test_a_non_test_cfg_item_still_fires(tmp_path: Path, attr: str) -> None:
    src = f"{attr}\nfn mk() -> reqwest::Client {{\n{_CALL}}}\n"
    assert _rules(_run(tmp_path, {"src/lib.rs": src})) == ["rust-tls-verify-disabled/danger-accept-invalid-certs"]


@pytest.mark.parametrize("attr", [
    "#[cfg(test)]", "#[cfg(all(test, feature = \"x\"))]", "#[cfg( test )]",
    # nested, and still test-only: every `any` branch needs `test`, a double negation is `test`
    "#[cfg(all(unix, test))]", "#[cfg(any(test, all(test, unix)))]", "#[cfg(not(not(test)))]",
    "#[cfg(all(target_os = \"linux\", any(test, all(test, unix))))]",
])
def test_a_test_only_cfg_item_is_silent(tmp_path: Path, attr: str) -> None:
    src = f"{attr}\nfn mk() -> reqwest::Client {{\n{_CALL}}}\n"
    assert _run(tmp_path, {"src/lib.rs": src}) == []


def test_a_noop_verifier_in_a_test_only_item_is_silent(tmp_path: Path) -> None:
    in_mod = "#[cfg(test)]\nmod tests {\n" + _NOOP_VERIFIER + "}\n"
    on_impl = _NOOP_VERIFIER.replace("impl ServerCertVerifier", "#[cfg(test)]\nimpl ServerCertVerifier", 1)
    assert _run(tmp_path, {"src/a.rs": in_mod}) == []
    assert _run(tmp_path, {"src/b.rs": on_impl}) == []


def test_a_noop_verifier_in_a_release_only_item_still_fires(tmp_path: Path) -> None:
    src = _NOOP_VERIFIER.replace("impl ServerCertVerifier", "#[cfg(not(test))]\nimpl ServerCertVerifier", 1)
    assert _rules(_run(tmp_path, {"src/a.rs": src})) == [_NOOP]


def test_a_verifier_that_only_names_an_error_type_still_fires(tmp_path: Path) -> None:
    # `Err` as a substring of `rustls::Error` used to count as an error path.
    src = _NOOP_VERIFIER.replace(
        "        Ok(ServerCertVerified::assertion())\n",
        "        let _e: Option<rustls::Error> = None;\n        Ok(ServerCertVerified::assertion())\n",
    )
    assert _rules(_run(tmp_path, {"src/tls.rs": src})) == [_NOOP]
