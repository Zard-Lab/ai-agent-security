from __future__ import annotations

from agentsec.findings import _is_review_finding
from agentsec.guards.jwt_token_kind_confusion import JwtTokenKindConfusionGuard
from tests.guards._common import *  # noqa: F401,F403

_RULE = "jwt-token-kind-confusion/user-mintable-token-accepted"

# The audited shape, split across files the way an app is: the audience constant in one module, the
# session-gated minting route in another, the verifier in a third, and two routes that trust that
# verifier (a token exchange and a sign-in completion) in a fourth.
_CONSTANTS = 'WIDGET_TOKEN_AUDIENCE: str = "app-widget"\n'

_VERIFIER = (
    "import jwt\n"
    "from app.constants import WIDGET_TOKEN_AUDIENCE\n"
    "\n"
    "def validate_widget_token(token: str, secret: str) -> dict:\n"
    "    return jwt.decode(\n"
    "        token,\n"
    "        secret,\n"
    '        algorithms=["HS256"],\n'
    "        audience=WIDGET_TOKEN_AUDIENCE,\n"
    '        issuer="app-host",\n'
    "    )\n"
)


def _route(
    *,
    decorator: str = '@router.post("/api/widget-token")',
    name: str = "generate_widget_token",
    params: str = "user: dict = Depends(verify_token)",
    payload: str = '{"sub": user["id"], "email": user["email"], "aud": "app-widget", "iss": "app-host"}',
    encode: str = 'jwt.encode(payload, secret, algorithm="HS256")',
    extra: str = "",
) -> str:
    return (
        "import jwt\n"
        "from fastapi import APIRouter, Depends\n"
        "from app.auth import verify_token\n"
        "\n"
        "router = APIRouter()\n"
        f"{extra}"
        "\n"
        f"{decorator}\n"
        f"async def {name}({params}) -> dict:\n"
        "    secret = load_widget_secret()\n"
        f"    payload = {payload}\n"
        f"    token = {encode}\n"
        '    return {"token": token}\n'
    )


def _consumer(path: str, name: str) -> str:
    return (
        f'@router.post("{path}")\n'
        f"async def {name}(body: dict) -> dict:\n"
        '    return validate_widget_token(body["token"], "s")\n'
    )


_TWO_CONSUMERS = (
    "from fastapi import APIRouter\n"
    "from app.token_validation import validate_widget_token\n"
    "\n"
    "router = APIRouter()\n"
    "\n"
    + _consumer("/api/widget/exchange", "widget_exchange")
    + "\n"
    + _consumer("/sso/complete", "sso_complete")
)


def _repo(
    tmp_path: Path,
    route: str,
    verifier: str = _VERIFIER,
    constants: str = _CONSTANTS,
    consumers: str = _TWO_CONSUMERS,
) -> Path:
    app = tmp_path / "app"
    (app / "routes").mkdir(parents=True)
    (app / "constants.py").write_text(constants, encoding="utf-8")
    (app / "token_validation.py").write_text(verifier, encoding="utf-8")
    (app / "routes" / "auth_routes.py").write_text(route, encoding="utf-8")
    (app / "routes" / "consumers.py").write_text(consumers, encoding="utf-8")
    return tmp_path


def _run(root: Path) -> list[Finding]:
    return JwtTokenKindConfusionGuard().run(root, _fastapi_prof(root))


# --- fires ------------------------------------------------------------------------------------


def test_jwt_token_kind_confusion_flags_session_route_minting_a_verifier_token(tmp_path: Path) -> None:
    findings = _run(_repo(tmp_path, _route()))
    assert len(findings) == 1
    f = findings[0]
    assert f.rule == _RULE
    assert f.severity == "medium"
    assert f.location.replace("\\", "/").endswith("app/routes/auth_routes.py:11")
    assert "generate_widget_token" in f.message
    assert "token_validation.py:5" in f.message.replace("\\", "/")
    assert f.standards == ["OWASP:A07", "CWE-290"]


def test_the_finding_is_a_review_signal(tmp_path: Path) -> None:
    (f,) = _run(_repo(tmp_path, _route()))
    assert _is_review_finding(f) is True


def test_inline_payload_dict_fires(tmp_path: Path) -> None:
    route = _route(encode='jwt.encode({"sub": "u", "aud": "app-widget", "iss": "app-host"}, secret)')
    assert [f.rule for f in _run(_repo(tmp_path, route))] == [_RULE]


def test_the_latest_binding_of_the_payload_name_is_the_one_read(tmp_path: Path) -> None:
    # An earlier `payload = {...}` with a different audience must not hide the one actually encoded.
    route = _route(payload='{"aud": "other"}\n    payload = {"sub": "u", "aud": "app-widget", "iss": "app-host"}')
    assert len(_run(_repo(tmp_path, route))) == 1


def test_python_jose_security_and_dep_alias_forms_fire(tmp_path: Path) -> None:
    for i, params in enumerate((
        "user: dict = Security(get_current_user)",
        "user: CurrentUserDep",
        "user: Annotated[dict, Depends(get_current_user)]",
    )):
        root = tmp_path / str(i)
        route = _route(params=params).replace("import jwt\n", "from jose import jwt\n", 1)
        assert len(_run(_repo(root, route))) == 1, params


def test_a_verifier_with_no_issuer_pin_still_matches(tmp_path: Path) -> None:
    verifier = _VERIFIER.replace('        issuer="app-host",\n', "")
    assert len(_run(_repo(tmp_path, _route(), verifier=verifier))) == 1


def test_a_typ_header_of_plain_jwt_is_not_a_kind_marker(tmp_path: Path) -> None:
    route = _route(encode='jwt.encode(payload, secret, algorithm="HS256", headers={"typ": "JWT"})')
    assert len(_run(_repo(tmp_path, route))) == 1


# --- stays silent (FP-bait), each next to the direction it trades against ----------------------


def test_login_route_with_a_password_form_is_silent(tmp_path: Path) -> None:
    for i, params in enumerate((
        "form: OAuth2PasswordRequestForm = Depends()",
        "form: OAuth2PasswordRequestForm = Depends(OAuth2PasswordRequestForm)",
        "creds: HTTPBasicCredentials = Depends(security)",
    )):
        route = _route(decorator='@router.post("/token")', name="login", params=params)
        assert _run(_repo(tmp_path / str(i), route)) == [], params


def test_refresh_route_is_silent_but_the_same_route_otherwise_fires(tmp_path: Path) -> None:
    refresh_path = _route(decorator='@router.post("/auth/refresh")', name="renew")
    refresh_name = _route(name="refresh_access_token")
    assert _run(_repo(tmp_path / "a", refresh_path)) == []
    assert _run(_repo(tmp_path / "b", refresh_name)) == []
    assert len(_run(_repo(tmp_path / "c", _route(name="renew")))) == 1


def test_route_without_a_session_dependency_is_silent(tmp_path: Path) -> None:
    route = _route(params="db: Session = Depends(get_db)")
    assert _run(_repo(tmp_path, route)) == []


def test_a_kind_claim_or_typed_header_silences_the_minter(tmp_path: Path) -> None:
    for key in ("typ", "type", "token_type", "token_use", "purpose", "kind"):
        route = _route(payload=f'{{"sub": "u", "aud": "app-widget", "iss": "app-host", "{key}": "widget"}}')
        assert _run(_repo(tmp_path / key, route)) == [], key
    route = _route(encode='jwt.encode(payload, secret, headers={"typ": "widget+jwt"})')
    assert _run(_repo(tmp_path / "header", route)) == []


_BASE = '{"sub": "u", "aud": "app-widget", "iss": "app-host"}'


def test_a_kind_claim_added_after_the_payload_literal_silences_the_minter(tmp_path: Path) -> None:
    for i, mutation in enumerate((
        'payload["purpose"] = "widget"',
        'payload.update(token_use="widget")',
        'payload.update({"typ": "widget+jwt"})',
        'payload.setdefault("kind", "widget")',
        'payload |= {"type": "widget"}',
    )):
        assert _run(_repo(tmp_path / str(i), _route(payload=f"{_BASE}\n    {mutation}"))) == [], mutation
    # Both directions: a store that is not a kind claim, or a marker added after the encode call,
    # leaves the token unmarked.
    route = _route(payload=f'{_BASE}\n    payload["exp"] = 1')
    assert len(_run(_repo(tmp_path / "exp", route))) == 1
    route = _route(encode='jwt.encode(payload, secret)\n    payload["purpose"] = "widget"')
    assert len(_run(_repo(tmp_path / "after", route))) == 1


def test_a_payload_whose_keys_cannot_be_known_claims_nothing(tmp_path: Path) -> None:
    # Any of these may carry a kind claim the guard cannot see, so it claims nothing, the same as an
    # unresolvable `aud`. The literal payload they start from fires (the positive test).
    for i, payload in enumerate((
        '{**BASE_CLAIMS, "aud": "app-widget", "iss": "app-host"}',
        f"{_BASE}\n    payload = add_kind_claim(payload)",
        f'{_BASE}\n    payload[claim_name] = "widget"',
        f"{_BASE}\n    payload.update(extra_claims)",
    )):
        assert _run(_repo(tmp_path / str(i), _route(payload=payload))) == [], payload


def test_edits_on_the_binding_or_call_line_are_ordered_by_column(tmp_path: Path) -> None:
    # Both directions: a marker after the binding on its own line, or before the call on its line,
    # silences; one after the call on the call's line does not, nor does a non-kind store.
    route = _route(payload=f'{_BASE}; payload["purpose"] = "widget"')
    assert _run(_repo(tmp_path / "binding", route)) == []
    route = _route(encode='0\n    payload["purpose"] = "widget"; token = jwt.encode(payload, secret)')
    assert _run(_repo(tmp_path / "call", route)) == []
    route = _route(encode='jwt.encode(payload, secret); payload["purpose"] = "widget"')
    assert len(_run(_repo(tmp_path / "after", route))) == 1
    route = _route(payload=f'{_BASE}; payload["exp"] = 1')
    assert len(_run(_repo(tmp_path / "exp", route))) == 1


def test_a_tuple_or_walrus_edit_of_the_payload_claims_nothing(tmp_path: Path) -> None:
    for i, payload in enumerate((
        f'{_BASE}\n    payload["purpose"], ttl = "widget", 60',
        f'{_BASE}\n    if (payload := {{**payload, "purpose": "widget"}}):\n        pass',
    )):
        assert _run(_repo(tmp_path / str(i), _route(payload=payload))) == [], payload


def test_a_removed_kind_claim_no_longer_marks_the_token(tmp_path: Path) -> None:
    # Both directions: deleting or popping the marker fires; removing another claim stays silent.
    marked = '{"sub": "u", "aud": "app-widget", "iss": "app-host", "purpose": "widget"}'
    for i, edit in enumerate(('del payload["purpose"]', 'payload.pop("purpose")', "payload.clear()\n    payload.update(aud=\"app-widget\", iss=\"app-host\")")):
        assert len(_run(_repo(tmp_path / f"gone{i}", _route(payload=f"{marked}\n    {edit}")))) == 1, edit
    for i, edit in enumerate(('del payload["sub"]', 'payload.pop("sub", None)')):
        assert _run(_repo(tmp_path / f"kept{i}", _route(payload=f"{marked}\n    {edit}"))) == [], edit
    assert _run(_repo(tmp_path / "opaque", _route(payload=f"{marked}\n    payload.pop(claim_name)"))) == []


def test_an_annotated_payload_binding_is_read(tmp_path: Path) -> None:
    # Both directions: an annotated unmarked literal fires, an annotated marked one does not, and
    # an annotated rebinding to something else claims nothing.
    annotated = _route().replace("    payload = {", "    payload: dict = {")
    assert len(_run(_repo(tmp_path / "plain", annotated))) == 1
    marked = annotated.replace('"iss": "app-host"}', '"iss": "app-host", "purpose": "widget"}')
    assert _run(_repo(tmp_path / "marked", marked)) == []
    rebound = _route(payload=f"{_BASE}\n    payload: dict = add_kind_claim(payload)")
    assert _run(_repo(tmp_path / "rebound", rebound)) == []


def test_claims_stored_after_the_payload_literal_are_the_ones_read(tmp_path: Path) -> None:
    # Both directions: a matching `aud`/`iss` stored onto the payload fires, a distinct one does not,
    # and the latest store is the one encoded.
    built = '{"sub": "u"}\n    payload["aud"] = "app-widget"\n    payload["iss"] = "app-host"'
    assert len(_run(_repo(tmp_path / "match", _route(payload=built)))) == 1
    distinct = built.replace('"aud"] = "app-widget"', '"aud"] = "app-widget-reauth"')
    assert _run(_repo(tmp_path / "distinct", _route(payload=distinct))) == []
    overwritten = f'{_BASE}\n    payload["aud"] = "app-widget-reauth"'
    assert _run(_repo(tmp_path / "overwritten", _route(payload=overwritten))) == []


def test_a_distinct_audience_is_silent(tmp_path: Path) -> None:
    route = _route(payload='{"sub": "u", "aud": "app-widget-reauth", "iss": "app-host"}')
    assert _run(_repo(tmp_path, route)) == []


def test_a_distinct_issuer_is_silent(tmp_path: Path) -> None:
    route = _route(payload='{"sub": "u", "aud": "app-widget", "iss": "agent-api"}')
    assert _run(_repo(tmp_path, route)) == []


def test_an_unresolvable_verifier_issuer_claims_nothing(tmp_path: Path) -> None:
    verifier = _VERIFIER.replace('issuer="app-host"', "issuer=self._issuer")
    assert _run(_repo(tmp_path, _route(), verifier=verifier)) == []


def test_an_rs256_only_verifier_does_not_accept_an_hs256_minter(tmp_path: Path) -> None:
    verifier = _VERIFIER.replace('algorithms=["HS256"]', 'algorithms=["RS256"]')
    assert _run(_repo(tmp_path, _route(), verifier=verifier)) == []
    # PyJWT's default algorithm is HS256, so a minter that passes none is still matched by HS256.
    route = _route(encode="jwt.encode(payload, secret)")
    assert len(_run(_repo(tmp_path / "default-alg", route))) == 1


def test_a_verifier_that_lives_only_in_tests_is_not_a_verifier(tmp_path: Path) -> None:
    root = _repo(tmp_path, _route(), verifier="X = 1\n")
    (root / "tests").mkdir()
    (root / "tests" / "test_widget.py").write_text(_VERIFIER, encoding="utf-8")
    assert _run(root) == []


def test_a_minter_inside_tests_is_not_anchored(tmp_path: Path) -> None:
    root = _repo(tmp_path, "X = 1\n")
    (root / "tests").mkdir()
    (root / "tests" / "test_routes.py").write_text(_route(), encoding="utf-8")
    assert _run(root) == []


def test_a_constant_bound_to_two_values_resolves_to_nothing(tmp_path: Path) -> None:
    root = _repo(tmp_path, _route())
    (root / "app" / "other_constants.py").write_text('WIDGET_TOKEN_AUDIENCE = "something-else"\n', encoding="utf-8")
    assert _run(root) == []


def test_a_verifier_with_one_consumer_is_that_consumers_own(tmp_path: Path) -> None:
    # A dedicated token (a download link minted for its own download route) is the RFC's "distinct
    # aud per kind" done right, even with no kind claim. Both directions: one consumer is silent, a
    # second consumer of the same verifier fires.
    one = _TWO_CONSUMERS.split("\n\n@router")[0] + "\n\n" + _consumer("/api/widget/exchange", "widget_exchange")
    assert _run(_repo(tmp_path / "one", _route(), consumers=one)) == []
    assert len(_run(_repo(tmp_path / "two", _route()))) == 1


def test_a_decode_inside_its_own_route_is_a_dedicated_verifier(tmp_path: Path) -> None:
    # The shape a real repo in the measurement corpus uses (minus its `purpose` claim): the
    # download route decodes the token itself, so nothing else can be handed it. No special case
    # does this: a route handler has no callers, so the verifier has no second consumer.
    verifier = (
        "import jwt\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "\n"
        '@router.get("/api/exports/file")\n'
        "def download(token: str) -> dict:\n"
        '    return jwt.decode(token, "k", algorithms=["HS256"], audience="app-widget", issuer="app-host")\n'
    )
    assert _run(_repo(tmp_path, _route(), verifier=verifier, consumers="X = 1\n")) == []


def test_a_verifier_reached_through_a_helper_chain_still_counts_its_consumers(tmp_path: Path) -> None:
    # The decode sits two calls below the routes (`_decode` <- `validate_widget_token` <- 2 routes).
    verifier = (
        "import jwt\n"
        "from app.constants import WIDGET_TOKEN_AUDIENCE\n"
        "\n"
        "def _decode(token: str, secret: str) -> dict:\n"
        '    return jwt.decode(token, secret, algorithms=["HS256"], audience=WIDGET_TOKEN_AUDIENCE, issuer="app-host")\n'
        "\n"
        "def validate_widget_token(token: str, secret: str) -> dict:\n"
        "    return _decode(token, secret)\n"
    )
    assert len(_run(_repo(tmp_path, _route(), verifier=verifier))) == 1


def _verifier_chain(levels: int) -> str:
    """A verifier whose decode sits `levels` calls below the two consumer routes."""
    lines = [
        "import jwt",
        "from app.constants import WIDGET_TOKEN_AUDIENCE",
        "",
        "def _h1(token: str, secret: str) -> dict:",
        '    return jwt.decode(token, secret, algorithms=["HS256"], audience=WIDGET_TOKEN_AUDIENCE, issuer="app-host")',
        "",
    ]
    for i in range(2, levels):
        lines += [f"def _h{i}(token: str, secret: str) -> dict:", f"    return _h{i - 1}(token, secret)", ""]
    lines += ["def validate_widget_token(token: str, secret: str) -> dict:", f"    return _h{levels - 1}(token, secret)", ""]
    return "\n".join(lines)


def test_the_caller_walk_stops_at_four_levels(tmp_path: Path) -> None:
    assert len(_run(_repo(tmp_path / "four", _route(), verifier=_verifier_chain(4)))) == 1
    assert _run(_repo(tmp_path / "five", _route(), verifier=_verifier_chain(5))) == []


def test_a_minter_with_no_iss_does_not_match_an_issuer_pinned_verifier(tmp_path: Path) -> None:
    # PyJWT rejects a token missing the `iss` its verifier pins.
    route = _route(payload='{"sub": "u", "aud": "app-widget"}')
    assert _run(_repo(tmp_path, route)) == []


def test_no_verifier_means_no_finding(tmp_path: Path) -> None:
    assert _run(_repo(tmp_path, _route(), verifier="X = 1\n")) == []


# --- the pragma: a line-scoped COMMENT on the encode call (#424) -----------------------------


def test_pragma_comment_on_the_encode_line_suppresses(tmp_path: Path) -> None:
    route = _route(
        encode='jwt.encode(payload, secret, algorithm="HS256")  # security: allow-jwt-token-kind-confusion'
    )
    assert _run(_repo(tmp_path, route)) == []


def test_pragma_on_a_continuation_line_of_the_call_suppresses(tmp_path: Path) -> None:
    route = _route(encode='jwt.encode(\n        payload,  # security: allow-jwt-token-kind-confusion\n        secret,\n    )')
    assert _run(_repo(tmp_path, route)) == []


def test_pragma_inside_a_string_literal_does_not_suppress(tmp_path: Path) -> None:
    route = _route(extra='NOTE = "# security: allow-jwt-token-kind-confusion"\n')
    assert len(_run(_repo(tmp_path, route))) == 1


def test_pragma_elsewhere_in_the_file_does_not_suppress(tmp_path: Path) -> None:
    route = "# security: allow-jwt-token-kind-confusion\n" + _route()
    assert len(_run(_repo(tmp_path, route))) == 1


# --- gate and totality ------------------------------------------------------------------------


def test_applies_needs_python_and_fastapi(tmp_path: Path) -> None:
    g = JwtTokenKindConfusionGuard()
    assert g.applies(_fastapi_prof(tmp_path)) is True
    assert g.applies(_pyprof(tmp_path)) is False
    assert g.applies(mkprofile(tmp_path, features={"fastapi"})) is False


def test_an_unparseable_file_is_skipped_not_raised(tmp_path: Path) -> None:
    root = _repo(tmp_path, _route())
    (root / "app" / "broken.py").write_text("def broken(:\n    jwt.encode(\n", encoding="utf-8")
    assert len(_run(root)) == 1


# --- #1233: the library under any name, `dict(...)` payloads, and mints in a helper ------------


def _imported(imp: str, **kw: str) -> str:
    """`_route(**kw)` with its `import jwt` line replaced by `imp`."""
    return _route(**kw).replace("import jwt\n", imp + "\n", 1)


def test_a_bare_encode_imported_from_the_library_fires(tmp_path: Path) -> None:
    for i, (imp, name) in enumerate((
        ("from jwt import encode", "encode"),
        ("from jose.jwt import encode as enc", "enc"),
        ("from jwt.api_jwt import encode", "encode"),
    )):
        route = _imported(imp, encode=f'{name}(payload, secret, algorithm="HS256")')
        assert len(_run(_repo(tmp_path / str(i), route))) == 1, imp


def test_a_bare_encode_that_is_not_the_librarys_is_not_a_mint(tmp_path: Path) -> None:
    # FP-bait for the widening above: the name is read by what the file binds it to.
    local = "def encode(payload: dict, key: str, algorithm: str = '') -> str:\n    return ''\n"
    for i, (imp, extra) in enumerate((("from codecs import encode", ""), ("import jwt", local))):
        route = _imported(imp, encode='encode(payload, secret, algorithm="HS256")', extra=extra)
        assert _run(_repo(tmp_path / str(i), route)) == [], imp


def test_a_module_alias_of_the_library_fires(tmp_path: Path) -> None:
    for i, imp in enumerate(("import jwt as _j", "import jose.jwt as _j", "from jose import jwt as _j")):
        route = _imported(imp, encode='_j.encode(payload, secret, algorithm="HS256")')
        assert len(_run(_repo(tmp_path / str(i), route))) == 1, imp


def test_an_alias_of_another_module_is_not_a_jwt_call(tmp_path: Path) -> None:
    route = _imported("import base64 as _j", encode="_j.encode(payload, secret)")
    assert _run(_repo(tmp_path, route)) == []


def test_a_verifier_calling_a_bare_decode_from_the_library_counts(tmp_path: Path) -> None:
    verifier = _VERIFIER.replace("import jwt\n", "from jwt import decode\n", 1).replace("jwt.decode(", "decode(", 1)
    assert len(_run(_repo(tmp_path, _route(), verifier=verifier))) == 1


def test_a_bare_decode_from_another_module_is_not_a_verifier(tmp_path: Path) -> None:
    verifier = _VERIFIER.replace("import jwt\n", "from app.codec import decode\n", 1).replace("jwt.decode(", "decode(", 1)
    assert _run(_repo(tmp_path, _route(), verifier=verifier)) == []


def test_a_dict_call_payload_is_read_like_a_literal(tmp_path: Path) -> None:
    for i, payload in enumerate((
        'dict(sub="u", aud="app-widget", iss="app-host")',
        'dict({"sub": "u", "aud": "app-widget"}, iss="app-host")',
        '{"sub": "u"}\n    payload.update(dict(aud="app-widget", iss="app-host"))',
        '{"sub": "u"}\n    payload |= dict(aud="app-widget", iss="app-host")',
    )):
        assert len(_run(_repo(tmp_path / str(i), _route(payload=payload)))) == 1, payload
    inline = _route(encode='jwt.encode(dict(sub="u", aud="app-widget", iss="app-host"), secret)')
    assert len(_run(_repo(tmp_path / "inline", inline))) == 1


def test_a_dict_call_whose_keys_cannot_be_known_claims_nothing(tmp_path: Path) -> None:
    # FP-bait: each of these may carry a kind claim the guard cannot see.
    for i, payload in enumerate((
        'dict(**BASE_CLAIMS, aud="app-widget", iss="app-host")',
        'dict(base_claims, aud="app-widget", iss="app-host")',
        'OrderedDict(sub="u", aud="app-widget", iss="app-host")',
        f"{_BASE}\n    payload.update(dict(**extra_claims, sub=\"u\"))",
    )):
        assert _run(_repo(tmp_path / str(i), _route(payload=payload))) == [], payload


def test_a_kind_claim_in_a_dict_call_silences_the_minter(tmp_path: Path) -> None:
    for i, payload in enumerate((
        'dict(sub="u", aud="app-widget", iss="app-host", purpose="widget")',
        'dict({"sub": "u", "aud": "app-widget", "iss": "app-host", "typ": "widget"})',
        f'{_BASE}\n    payload.update(dict(purpose="widget"))',
        f'{_BASE}\n    payload |= dict(token_use="widget")',
    )):
        assert _run(_repo(tmp_path / str(i), _route(payload=payload))) == [], payload


def test_a_dict_call_header_typ_is_read_like_a_literal(tmp_path: Path) -> None:
    # Both directions: a typed header silences, and a plain `JWT` typ (the keyword overriding the
    # positional, as `dict` does) or no typ at all still fires.
    for i, headers in enumerate((
        'dict(typ="widget+jwt")',
        'dict({"typ": "widget+jwt"})',
        'dict({"typ": "JWT"}, typ="widget+jwt")',
    )):
        route = _route(encode=f"jwt.encode(payload, secret, headers={headers})")
        assert _run(_repo(tmp_path / f"typed{i}", route)) == [], headers
    for i, headers in enumerate(('dict(typ="JWT")', 'dict({"typ": "widget+jwt"}, typ="JWT")', 'dict(kid="k1")')):
        route = _route(encode=f"jwt.encode(payload, secret, headers={headers})")
        assert len(_run(_repo(tmp_path / f"plain{i}", route))) == 1, headers


_HELPER = (
    "import jwt\n"
    "\n"
    "def mint_widget_token(user: dict, secret: str) -> str:\n"
    '    payload = {"sub": user["id"], "aud": "app-widget", "iss": "app-host"}\n'
    '    return jwt.encode(payload, secret, algorithm="HS256")\n'
)
_HELPER_CALL = "mint_widget_token(user, secret)"


def _helper_route(**kw: str) -> str:
    return _route(**{"payload": "None", "encode": _HELPER_CALL, **kw})


def _helper_repo(tmp_path: Path, route: str | None = None, helper: str = _HELPER) -> Path:
    """The audited shape with the mint moved into `app/services/tokens.py`, a file the route imports
    nothing from by path: the helper is resolved by its name."""
    root = _repo(tmp_path, _helper_route() if route is None else route)
    (root / "app" / "services").mkdir()
    (root / "app" / "services" / "tokens.py").write_text(helper, encoding="utf-8")
    return root


def test_a_mint_in_a_helper_in_another_file_fires_at_the_helpers_encode(tmp_path: Path) -> None:
    (f,) = _run(_helper_repo(tmp_path))
    assert f.rule == _RULE
    assert f.location.replace("\\", "/").endswith("app/services/tokens.py:5")
    assert "Route handler `generate_widget_token` requires a signed-in user and calls `mint_widget_token`" in f.message
    assert _is_review_finding(f) is True


def test_a_mint_in_a_helper_in_the_same_file_fires(tmp_path: Path) -> None:
    route = _helper_route(extra=_HELPER.replace("import jwt\n\n", "", 1))
    (f,) = _run(_repo(tmp_path, route))
    assert f.location.replace("\\", "/").endswith("app/routes/auth_routes.py:8")


def test_a_helper_two_calls_down_or_a_service_method_fires(tmp_path: Path) -> None:
    two_hop = _HELPER + "\ndef issue_widget(user: dict, secret: str) -> str:\n    return mint_widget_token(user, secret)\n"
    root = _helper_repo(tmp_path / "two", route=_helper_route(encode="issue_widget(user, secret)"), helper=two_hop)
    assert len(_run(root)) == 1
    method = (
        "import jwt\n"
        "\n"
        "class TokenService:\n"
        "    def mint_widget_token(self, user: dict, secret: str) -> str:\n"
        '        return jwt.encode({"sub": "u", "aud": "app-widget", "iss": "app-host"}, secret)\n'
    )
    root = _helper_repo(tmp_path / "method", route=_helper_route(encode="tokens.mint_widget_token(user, secret)"), helper=method)
    assert len(_run(root)) == 1


def _helper_chain(levels: int) -> str:
    """`mint_1` holds the encode and the route calls `mint_<levels>`: the encode is `levels` calls down."""
    lines = [
        "import jwt",
        "",
        "def mint_1(user: dict, secret: str) -> str:",
        '    return jwt.encode({"sub": "u", "aud": "app-widget", "iss": "app-host"}, secret)',
        "",
    ]
    for i in range(2, levels + 1):
        lines += [f"def mint_{i}(user: dict, secret: str) -> str:", f"    return mint_{i - 1}(user, secret)", ""]
    return "\n".join(lines)


def test_the_helper_walk_stops_at_four_calls(tmp_path: Path) -> None:
    for levels, expected in ((4, 1), (5, 0)):
        route = _helper_route(encode=f"mint_{levels}(user, secret)")
        root = _helper_repo(tmp_path / str(levels), route=route, helper=_helper_chain(levels))
        assert len(_run(root)) == expected, levels


def test_a_recursive_helper_is_reported_once(tmp_path: Path) -> None:
    helper = _HELPER.replace(
        "    payload = {",
        "    if not user:\n        return mint_widget_token({\"id\": \"x\"}, secret)\n    payload = {",
        1,
    )
    assert len(_run(_helper_repo(tmp_path, helper=helper))) == 1


def test_a_helper_reached_from_two_routes_is_reported_once_naming_both(tmp_path: Path) -> None:
    second = (
        '\n@router.post("/api/widget-token/v2")\n'
        "async def widget_token_v2(user: dict = Depends(verify_token)) -> dict:\n"
        '    return {"token": mint_widget_token(user, "s")}\n'
    )
    (f,) = _run(_helper_repo(tmp_path, route=_helper_route() + second))
    assert "`generate_widget_token` (and 1 other route handler) requires" in f.message


def test_a_helper_name_defined_twice_is_not_followed(tmp_path: Path) -> None:
    # Two definitions could be either; following one could only invent a finding. The decoy mints
    # the same token, so following EITHER definition would fire. The single definition fires
    # (`test_a_mint_in_a_helper_in_another_file_fires_at_the_helpers_encode`).
    root = _helper_repo(tmp_path)
    (root / "app" / "admin.py").write_text(_HELPER, encoding="utf-8")
    assert _run(root) == []


def test_a_helper_whose_audience_is_a_parameter_claims_nothing(tmp_path: Path) -> None:
    # A documented false negative: arguments are not bound to parameters.
    helper = _HELPER.replace('"aud": "app-widget"', '"aud": audience').replace(
        "secret: str) -> str:", "secret: str, audience: str) -> str:"
    )
    route = _helper_route(encode='mint_widget_token(user, secret, "app-widget")')
    assert _run(_helper_repo(tmp_path, route=route, helper=helper)) == []


def test_a_helper_reached_only_by_a_route_without_a_session_is_silent(tmp_path: Path) -> None:
    for name, route in (
        ("login", _helper_route(decorator='@router.post("/token")', name="login",
                                params="form: OAuth2PasswordRequestForm = Depends()")),
        ("refresh", _helper_route(decorator='@router.post("/auth/refresh")', name="renew")),
        ("public", _helper_route(params="db: Session = Depends(get_db)")),
    ):
        assert _run(_helper_repo(tmp_path / name, route=route)) == [], name


def test_a_helper_a_login_route_also_calls_is_a_reissue_not_a_second_kind(tmp_path: Path) -> None:
    # The corpus shape behind this rule: a password change rotates the session through the same
    # helper login and sign-up use, so the signed-in user gets back the token they already hold.
    session_route = _helper_route(name="change_password")
    login = (
        '\n@router.post("/login")\n'
        "async def login(body: dict) -> dict:\n"
        '    return {"token": mint_widget_token(body, "s")}\n'
    )
    assert _run(_helper_repo(tmp_path / "reissue", route=session_route + login)) == []
    # Both directions: with no such route, or with the login reaching a DIFFERENT helper, it fires.
    assert len(_run(_helper_repo(tmp_path / "only", route=session_route))) == 1
    other = _HELPER + '\ndef mint_session(user: dict) -> str:\n    return jwt.encode({"sub": "u"}, "k")\n'
    login_other = login.replace("mint_widget_token(body, \"s\")", "mint_session(body)")
    assert len(_run(_helper_repo(tmp_path / "other", route=session_route + login_other, helper=other))) == 1


def test_a_reissue_needs_a_route_that_hands_the_token_out(tmp_path: Path) -> None:
    # Only a login or sign-up route marks the helper's token as the one being re-issued (PR #1258
    # round 1, M1; Marconi's review). A second route whose auth the guard cannot see (router-level
    # `dependencies=`), a plain public route, the token's own refresh route and an HTTPBasic admin
    # route reaching the same helper say nothing about the token's kind, so none of them may
    # silence the signed-in route's finding.
    for name, decorator, params in (
        ("router_auth", '@router.post("/api/widget-token/v2")', "user: dict"),
        ("decorator_auth", '@router.post("/api/widget-token/v3", dependencies=[Depends(verify_token)])',
         "user: dict"),
        ("public", '@router.get("/api/widget-preview")', "db: Session = Depends(get_db)"),
        ("own_refresh", '@router.post("/api/widget-token/refresh")', "user: dict = Depends(verify_token)"),
        ("refresh_word", '@router.post("/auth/rotate")', "body: dict"),
        ("http_basic", '@router.post("/admin/act-as")', "creds: HTTPBasicCredentials = Depends(HTTPBasic())"),
    ):
        second = (
            f"\n{decorator}\nasync def second_{name}({params}) -> dict:\n"
            '    return {"t": mint_widget_token({}, "s")}\n'
        )
        (f,) = _run(_helper_repo(tmp_path / name, route=_helper_route() + second))
        assert f.location.endswith("tokens.py:5"), name
    # The other direction: each route that hands the token out still makes it a re-issue.
    for name, decorator, func, params in (
        ("signin", '@router.post("/auth/sign-in")', "authenticate", "body: dict"),
        ("signup", '@router.post("/users")', "sign_up", "body: dict"),
        ("register", '@router.post("/auth/register")', "create_account", "body: dict"),
        ("form", '@router.post("/token")', "issue", "form: OAuth2PasswordRequestForm = Depends()"),
    ):
        issuer = (
            f"\n{decorator}\nasync def {func}({params}) -> dict:\n"
            '    return {"t": mint_widget_token({}, "s")}\n'
        )
        assert _run(_helper_repo(tmp_path / f"issuer_{name}", route=_helper_route() + issuer)) == [], name


_LOGIN = '\n@router.post("/login")\nasync def login(body: dict) -> dict:\n    return {"t": mint_widget_token(body, "s")}\n'


def test_a_signed_in_route_naming_the_tokens_user_from_the_request_is_not_a_reissue(tmp_path: Path) -> None:
    # Marconi's review of #1258: a login route also reaching the helper must not hide a signed-in
    # route that mints the token for a user the caller names (`/admin/act-as`).
    for name, params, call in (
        ("body", "body: dict, user: dict = Depends(verify_token)", 'mint_widget_token(body["user_id"], secret)'),
        ("path", "user_id: str, user: dict = Depends(verify_token)", "mint_widget_token({'id': user_id}, secret)"),
        ("keyword", "body: ActAsRequest, user: dict = Depends(verify_token)",
         "mint_widget_token(user=body.target, secret=secret)"),
        ("query", "uid: str = Query(...), user: dict = Depends(verify_token)", "mint_widget_token(uid, secret)"),
        ("field", "uid: Annotated[str, Field(min_length=1)], user: dict = Depends(verify_token)",
         "mint_widget_token(uid, secret)"),
        ("splat", "body: dict, user: dict = Depends(verify_token)", "mint_widget_token(**body)"),
        ("star", "body: list, user: dict = Depends(verify_token)", "mint_widget_token(*body)"),
        # A `*` argument binds every parameter: here the one passed on is not the first.
        ("star_wrapper", "body: list, user: dict = Depends(verify_token)", "session_from(*body)"),
        ("via_wrapper", "body: dict, user: dict = Depends(verify_token)", 'session_for(body["user_id"])'),
        ("via_method", "body: dict, user: dict = Depends(verify_token)", 'svc.session_for_user(body["user_id"])'),
    ):
        wrapper = (
            "\ndef session_for(uid):\n    return mint_widget_token({'id': uid}, 's')\n"
            "\nclass Svc:\n    def session_for_user(self, uid):\n        return mint_widget_token({'id': uid}, 's')\n"
            "\ndef session_from(tenant, uid):\n    return mint_widget_token({'id': uid}, 's')\n"
        )
        route = _helper_route(params=params, encode=call, extra=wrapper)
        (f,) = _run(_helper_repo(tmp_path / name, route=route + _LOGIN))
        assert f.location.endswith("tokens.py:5"), name
    # The other direction: the session's own user, a framework object, a dependency and a local
    # (the two corpus password-change routes) are still a re-issue.
    for name, params, call in (
        ("session", "user: dict = Depends(verify_token)", "mint_widget_token(user, secret)"),
        ("framework", "request: Request, response: Response, user: dict = Depends(verify_token)",
         "mint_widget_token(user, response)"),
        ("annotated_dep", "user: Annotated[dict, Depends(verify_token)]", "mint_widget_token(user, secret)"),
        ("local", "body: dict, user: dict = Depends(verify_token)", "mint_widget_token(payload, secret)"),
        ("unrelated_body_call", "body: dict, user: dict = Depends(verify_token)",
         'audit_log(body["note"]) or mint_widget_token(user, secret)'),
        # Round-3 review M1: a password-change service gets the request body and rotates the
        # session through the helper login uses, without passing the request value on to it.
        ("service_field", "body: dict, user: dict = Depends(verify_token)", "change_password(user, body.new_password)"),
        ("service_body", "body: dict, user: dict = Depends(verify_token)", "change_password(user, body)"),
        ("dep_alias", "db: SessionDep, user: dict = Depends(verify_token)", "mint_widget_token(user, db)"),
        ("plain_dep", "db: Session = Depends(get_db), user: dict = Depends(verify_token)", "mint_widget_token(user, db)"),
        ("quoted_framework", 'request: "Request", user: dict = Depends(verify_token)',
         "mint_widget_token(user, request)"),
        # Round-4 review M1: a request value reaching a parameter the token's `sub` does not read
        # (a lifetime, a remember-me flag, a key) still re-issues the caller's own token.
        ("non_subject_positional", "body: dict, user: dict = Depends(verify_token)",
         'mint_widget_token(user, body["secret"])'),
        ("non_subject_keyword", "body: dict, user: dict = Depends(verify_token)",
         'mint_widget_token(user, secret=body["s"])'),
        ("non_subject_via_wrapper", "body: dict, user: dict = Depends(verify_token)",
         'session_with(user, body["ttl"])'),
    ):
        # `local` is the corpus shape: the row a password update returns, built from the request.
        payload = 'update_password(user, body["new_password"])' if name == "local" else "None"
        service = (
            "\ndef audit_log(x):\n    return x\n"
            "\ndef change_password(user, new_password):\n    store_hash(user, new_password)\n"
            "    return mint_widget_token(user, 's')\n"
            "\ndef session_with(user, ttl):\n    return mint_widget_token(user, ttl)\n"
        )
        route = _helper_route(params=params, encode=call, payload=payload, extra=service)
        assert _run(_helper_repo(tmp_path / f"own_{name}", route=route + _LOGIN)) == [], name


def test_the_caller_chosen_check_reads_the_tokens_subject_claim(tmp_path: Path) -> None:
    # Option 1 of the round-4 decision: a request value voids the re-issue skip only when it reaches
    # the parameter the token's subject reads. `sub` first, else the first of the fallback keys.
    by_user_id = (
        "import jwt\n"
        "\n"
        "def mint_widget_token(user_id: str, ttl: int = 60) -> str:\n"
        '    payload = {"user_id": user_id, "aud": "app-widget", "iss": "app-host", "ttl": ttl}\n'
        '    return jwt.encode(payload, "s", algorithm="HS256")\n'
    )
    params = "body: dict, user: dict = Depends(verify_token)"
    route = _helper_route(params=params, encode='mint_widget_token(body["uid"])')
    (f,) = _run(_helper_repo(tmp_path / "act_as", route=route + _LOGIN, helper=by_user_id))
    assert f.location.endswith("tokens.py:5")
    for name, call in (("ttl", 'mint_widget_token(user["id"], body["ttl"])'),
                       ("ttl_kw", 'mint_widget_token(user["id"], ttl=body["ttl"])')):
        route = _helper_route(params=params, encode=call)
        assert _run(_helper_repo(tmp_path / name, route=route + _LOGIN, helper=by_user_id)) == [], name
    # `sub` wins over another identity-looking claim: a new email in the caller's own token.
    by_sub = (
        "import jwt\n"
        "\n"
        "def mint_widget_token(user: dict, email: str) -> str:\n"
        '    payload = {"sub": user["id"], "id": email, "aud": "app-widget", "iss": "app-host"}\n'
        '    return jwt.encode(payload, "s", algorithm="HS256")\n'
    )
    route = _helper_route(params=params, encode='mint_widget_token(user, body["email"])')
    assert _run(_helper_repo(tmp_path / "email", route=route + _LOGIN, helper=by_sub)) == []


def test_a_route_called_by_name_is_not_followed_as_a_helper(tmp_path: Path) -> None:
    public = (
        '\n@router.get("/public-token")\n'
        "def public_token(user: dict, secret: str) -> str:\n"
        '    return jwt.encode({"sub": "u", "aud": "app-widget", "iss": "app-host"}, secret)\n'
    )
    route = _helper_route(encode="public_token(user, secret)", extra=public)
    assert _run(_repo(tmp_path, route)) == []


def test_pragma_on_the_helpers_encode_suppresses_but_not_on_the_routes_call(tmp_path: Path) -> None:
    helper = _HELPER.replace('algorithm="HS256")\n', 'algorithm="HS256")  # security: allow-jwt-token-kind-confusion\n')
    assert _run(_helper_repo(tmp_path / "helper", helper=helper)) == []
    route = _helper_route(encode=_HELPER_CALL + "  # security: allow-jwt-token-kind-confusion")
    assert len(_run(_helper_repo(tmp_path / "route", route=route))) == 1
