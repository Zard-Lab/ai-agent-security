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
