from __future__ import annotations

import time

import pytest

from agentsec.guards.auth_rate_limit_absent import AuthRateLimitAbsentGuard
from tests._timing import TimingBudget, assert_within, register
from tests.guards._common import *  # noqa: F401,F403


def test_auth_rate_limit_absent_login_path_fires(tmp_path: Path) -> None:
    (tmp_path / "routes.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.post('/login')\n"
        "async def authenticate_user(creds: dict) -> dict:\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python", "fastapi"}, python_dirs=["."])
    findings = AuthRateLimitAbsentGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "auth-rate-limit-absent/no-rate-limit"
    assert findings[0].severity == "medium"

def test_auth_rate_limit_absent_function_name_fires(tmp_path: Path) -> None:
    (tmp_path / "routes.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.post('/session')\n"
        "async def login(creds: dict) -> dict:\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python", "fastapi"}, python_dirs=["."])
    findings = AuthRateLimitAbsentGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "auth-rate-limit-absent/no-rate-limit"

def test_auth_rate_limit_absent_reset_password_path_fires(tmp_path: Path) -> None:
    (tmp_path / "routes.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.post('/reset-password')\n"
        "async def reset(creds: dict) -> dict:\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python", "fastapi"}, python_dirs=["."])
    findings = AuthRateLimitAbsentGuard().run(tmp_path, profile)
    assert len(findings) == 1

def test_auth_rate_limit_absent_slowapi_silences(tmp_path: Path) -> None:
    (tmp_path / "routes.py").write_text(
        "from fastapi import APIRouter\n"
        "from slowapi import Limiter\n"
        "router = APIRouter()\n"
        "@router.post('/login')\n"
        "async def login(creds: dict) -> dict:\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python", "fastapi"}, python_dirs=["."])
    assert AuthRateLimitAbsentGuard().run(tmp_path, profile) == []

def test_auth_rate_limit_absent_limiter_decorator_silences(tmp_path: Path) -> None:
    (tmp_path / "routes.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@limiter.limit('5/minute')\n"
        "@router.post('/login')\n"
        "async def login(creds: dict) -> dict:\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python", "fastapi"}, python_dirs=["."])
    assert AuthRateLimitAbsentGuard().run(tmp_path, profile) == []

def test_auth_rate_limit_absent_non_sensitive_route_silent(tmp_path: Path) -> None:
    (tmp_path / "routes.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.get('/products')\n"
        "async def list_products() -> dict:\n"
        "    return {'items': []}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python", "fastapi"}, python_dirs=["."])
    assert AuthRateLimitAbsentGuard().run(tmp_path, profile) == []

def test_auth_rate_limit_absent_tokens_resource_silent(tmp_path: Path) -> None:
    # "/tokens" (a resource listing) must not match the "/token" keyword — \b anchors it.
    (tmp_path / "routes.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.get('/tokens')\n"
        "async def list_api_tokens() -> dict:\n"
        "    return {'items': []}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python", "fastapi"}, python_dirs=["."])
    assert AuthRateLimitAbsentGuard().run(tmp_path, profile) == []

def test_auth_rate_limit_absent_token_path_fires(tmp_path: Path) -> None:
    (tmp_path / "routes.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.post('/oauth/token')\n"
        "async def issue_token(creds: dict) -> dict:\n"
        "    return {'access_token': '...'}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python", "fastapi"}, python_dirs=["."])
    findings = AuthRateLimitAbsentGuard().run(tmp_path, profile)
    assert len(findings) == 1

def test_auth_rate_limit_absent_pragma_silences(tmp_path: Path) -> None:
    (tmp_path / "routes.py").write_text(
        "# security: allow-unrated-auth-endpoint\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.post('/login')\n"
        "async def login(creds: dict) -> dict:\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python", "fastapi"}, python_dirs=["."])
    assert AuthRateLimitAbsentGuard().run(tmp_path, profile) == []

def test_auth_rate_limit_absent_applies_gate() -> None:
    profile = mkprofile(Path("/tmp"), features={"java", "fastapi"})
    assert AuthRateLimitAbsentGuard().applies(profile) is False

def test_auth_rate_limit_absent_applies_with_python() -> None:
    profile = mkprofile(Path("/tmp"), features={"python", "fastapi"})
    assert AuthRateLimitAbsentGuard().applies(profile) is True


# --- #472: rate limiting wired in another file (multi-file fixtures) ---------------------------
# The route file below carries no rate-limiting signal of its own; `main.py` wires the control.

_AUTH_ROUTE = (
    "from fastapi import APIRouter\n"
    "router = APIRouter()\n"
    "@router.post('/login')\n"
    "async def login(body: dict) -> dict:\n"
    "    return {}\n"
)
_MAIN_HEAD = (
    "from fastapi import Depends, FastAPI\n"
    "from fastapi_limiter.depends import RateLimiter\n"
    "from slowapi import Limiter\n"
    "from slowapi.middleware import SlowAPIMiddleware\n"
    "from slowapi.util import get_remote_address\n"
    "from routes import auth\n"
)
_LIMITS = "limiter = Limiter(key_func=get_remote_address, default_limits=['100/minute'])\n"
_SLOWAPI = _LIMITS + "app = FastAPI()\napp.state.limiter = limiter\napp.add_middleware(SlowAPIMiddleware)\n"
_RL_DEP = "[Depends(RateLimiter(times=5, seconds=60))]"


def _tree(root: Path, files: dict[str, str]) -> list[str]:
    for name, body in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    profile = mkprofile(root, features={"python", "fastapi"}, python_dirs=["."])
    return [f.location.replace("\\", "/") for f in AuthRateLimitAbsentGuard().run(root, profile)]


@pytest.mark.parametrize(
    "main",
    [
        _SLOWAPI + "app.include_router(auth.router)\n",
        "limiter = Limiter(key_func=get_remote_address, application_limits=['1000/hour'])\n"
        "app = FastAPI()\napp.add_middleware(SlowAPIMiddleware)\napp.include_router(auth.router)\n",
        "from starlette.middleware import Middleware\n" + _LIMITS
        + "app = FastAPI(middleware=[Middleware(SlowAPIMiddleware)])\napp.include_router(auth.router)\n",
        f"app = FastAPI()\napp.include_router(auth.router, dependencies={_RL_DEP})\n",
        f"_rl = {_RL_DEP}\napp = FastAPI()\napp.include_router(auth.router, dependencies=_rl)\n",
        "app = FastAPI()\napp.include_router(auth.router, dependencies=[Depends(deps.check_rate_limit)])\n",
        f"app = FastAPI(dependencies={_RL_DEP})\napp.include_router(auth.router)\n",
        f"_rl = {_RL_DEP}\napp = FastAPI(dependencies=_rl)\napp.include_router(auth.router)\n",
    ],
    ids=[
        "slowapi-default-limits", "slowapi-application-limits", "slowapi-middleware-list",
        "include-router-dependency", "include-router-dependency-var", "include-router-own-dependency",
        "app-dependency", "app-dependency-var",
    ],
)
def test_auth_rate_limit_absent_silent_when_main_py_wires_rate_limiting(tmp_path: Path, main: str) -> None:
    # #472: the idiomatic layout wires rate limiting once, in `main.py`. Before the fix every
    # auth route under `routes/` fired anyway, because the guard read only the route's own file.
    assert _tree(tmp_path, {"main.py": _MAIN_HEAD + main, "routes/auth.py": _AUTH_ROUTE}) == []


def test_auth_rate_limit_absent_silent_when_limiter_lives_in_a_sibling_module(tmp_path: Path) -> None:
    # The `Limiter` and the middleware only have to share a top-level directory, not a file.
    files = {
        "app/core/limiter.py": "from slowapi import Limiter\n" + _LIMITS,
        "app/main.py": (
            "from fastapi import FastAPI\nfrom slowapi.middleware import SlowAPIMiddleware\n"
            "from app.core.limiter import limiter\nfrom app.routes import auth\n"
            "app = FastAPI()\napp.state.limiter = limiter\napp.add_middleware(SlowAPIMiddleware)\n"
            "app.include_router(auth.router)\n"
        ),
        "app/routes/auth.py": _AUTH_ROUTE,
    }
    assert _tree(tmp_path, files) == []


def test_auth_rate_limit_absent_pragma_in_main_still_contributes_its_wiring(tmp_path: Path) -> None:
    # CLAUDE.md rule 4: the pragma gates where a finding is anchored, not what pass 1 reads.
    main = "# security: allow-unrated-auth-endpoint\n" + _MAIN_HEAD + _SLOWAPI
    assert _tree(tmp_path, {"main.py": main, "routes/auth.py": _AUTH_ROUTE}) == []


@pytest.mark.parametrize(
    "main",
    [
        "app = FastAPI()\napp.include_router(auth.router)\n",
        # slowapi needs BOTH halves, with limits on.
        "limiter = Limiter(key_func=get_remote_address)\n"
        "app = FastAPI()\napp.add_middleware(SlowAPIMiddleware)\napp.include_router(auth.router)\n",
        _LIMITS + "app = FastAPI()\napp.include_router(auth.router)\n",
        "limiter = Limiter(key_func=get_remote_address, default_limits=[])\n"
        "app = FastAPI()\napp.add_middleware(SlowAPIMiddleware)\napp.include_router(auth.router)\n",
        "limiter = Limiter(key_func=get_remote_address, default_limits=['1/second'], enabled=False)\n"
        "app = FastAPI()\napp.add_middleware(SlowAPIMiddleware)\napp.include_router(auth.router)\n",
        "limiter = Limiter(key_func=get_remote_address, default_limits=['1/second'], enabled=settings.RL)\n"
        "app = FastAPI()\napp.add_middleware(SlowAPIMiddleware)\napp.include_router(auth.router)\n",
        "limiter = Limiter(key_func=get_remote_address, default_limits=['1/second'], auto_check=False)\n"
        "app = FastAPI()\napp.add_middleware(SlowAPIMiddleware)\napp.include_router(auth.router)\n",
        # A registration that may not run, or does not run at all.
        _LIMITS + "app = FastAPI()\nif settings.RL:\n    app.add_middleware(SlowAPIMiddleware)\n"
        "app.include_router(auth.router)\n",
        _LIMITS + "app = FastAPI()\n# app.add_middleware(SlowAPIMiddleware)\napp.include_router(auth.router)\n",
        # The #473 router rules, inherited.
        f"app = FastAPI()\napp.include_router(auth.router, dependencies={_RL_DEP})\n"
        "app.include_router(auth.router, prefix='/v2')\n",
        f"app = FastAPI()\nif settings.RL:\n    app.include_router(auth.router, dependencies={_RL_DEP})\n",
        "app = FastAPI()\napp.include_router(auth.router, dependencies=[Depends(get_current_user)])\n",
        f"app = FastAPI()\n# app.include_router(auth.router, dependencies={_RL_DEP})\napp.include_router(auth.router)\n",
        # A dependency whose name only contains the letters, not the stem.
        "app = FastAPI(dependencies=[Depends(moderate_limit)])\napp.include_router(auth.router)\n",
    ],
    ids=[
        "no-control", "middleware-without-limits", "limits-without-middleware", "empty-limits",
        "limiter-disabled", "limiter-enabled-by-setting", "limiter-auto-check-off",
        "conditional-middleware", "commented-out-middleware", "dual-mount", "conditional-mount",
        "auth-only-dependency", "commented-out-mount", "non-rate-limit-dependency",
    ],
)
def test_auth_rate_limit_absent_still_fires_when_main_py_wiring_is_not_proof(
    tmp_path: Path, main: str
) -> None:
    # Rule 1, the direction #472 trades against: each `main.py` names a rate-limit control
    # without proving it limits `/login`, so the route keeps firing.
    files = {"main.py": _MAIN_HEAD + main, "routes/auth.py": _AUTH_ROUTE}
    assert _tree(tmp_path, files) == ["routes/auth.py:3"]


def test_auth_rate_limit_absent_still_fires_on_an_exempt_route_under_global_limits(tmp_path: Path) -> None:
    # slowapi's middleware never limits an `@<limiter>.exempt` route. The limiter is imported under
    # a name the same-file signal does not read (`@limiter.exempt` would match `@\w*limiter`).
    route = (
        "from fastapi import APIRouter\nfrom main import lim\nrouter = APIRouter()\n"
        "@router.post('/login')\n@lim.exempt\nasync def login(body: dict) -> dict:\n    return {}\n"
    )
    main = (
        _MAIN_HEAD + "lim = Limiter(key_func=get_remote_address, default_limits=['100/minute'])\n"
        "app = FastAPI()\napp.state.limiter = lim\napp.add_middleware(SlowAPIMiddleware)\n"
        "app.include_router(auth.router)\n"
    )
    assert _tree(tmp_path, {"main.py": main, "routes/auth.py": route}) == ["routes/auth.py:4"]


def test_auth_rate_limit_absent_still_fires_when_only_a_test_app_wires_rate_limiting(tmp_path: Path) -> None:
    # A test app's wiring never runs in front of the product's routes.
    files = {"tests/conftest.py": _MAIN_HEAD + _SLOWAPI, "routes/auth.py": _AUTH_ROUTE}
    assert _tree(tmp_path, files) == ["routes/auth.py:3"]


def test_auth_rate_limit_absent_still_fires_when_another_app_wires_rate_limiting(tmp_path: Path) -> None:
    # Monorepo: `svc_a/`'s global limits do not cover `svc_b/`'s routes, while a root-level
    # `main.py` (the earlier silent cases) covers the whole tree.
    files = {
        "svc_a/main.py": _MAIN_HEAD + _SLOWAPI,
        "svc_a/routes/auth.py": _AUTH_ROUTE,
        "svc_b/routes/auth_b.py": _AUTH_ROUTE,
    }
    assert _tree(tmp_path, files) == ["svc_b/routes/auth_b.py:3"]


def test_auth_rate_limit_absent_still_fires_on_a_stem_collision(tmp_path: Path) -> None:
    # Two `auth.py` modules: `include_router(auth.router, ...)` cannot say which one it mounts.
    files = {
        "main.py": _MAIN_HEAD + f"app = FastAPI()\napp.include_router(auth.router, dependencies={_RL_DEP})\n",
        "routes/auth.py": _AUTH_ROUTE,
        "v2/auth.py": _AUTH_ROUTE,
    }
    assert sorted(_tree(tmp_path, files)) == ["routes/auth.py:3", "v2/auth.py:3"]


def test_auth_rate_limit_absent_router_credit_is_per_router(tmp_path: Path) -> None:
    # A rate-limited mount of `auth.router` covers that router's routes only, not another receiver
    # in the same file. The guard reads only `@router.` / `@app.` decorators (a pre-existing scope
    # limit), so the uncovered receiver here is an `app`.
    route = _AUTH_ROUTE + (
        "app = FastAPI()\n@app.post('/register')\nasync def register(body: dict) -> dict:\n    return {}\n"
    )
    main = _MAIN_HEAD + f"app = FastAPI()\napp.include_router(auth.router, dependencies={_RL_DEP})\n"
    assert _tree(tmp_path, {"main.py": main, "routes/auth.py": route}) == ["routes/auth.py:7"]


def test_auth_rate_limit_absent_unparseable_main_gives_no_coverage(tmp_path: Path) -> None:
    # An unparseable `main.py` contributes no slowapi scope and raises nothing.
    files = {"main.py": _MAIN_HEAD + _SLOWAPI + "def broken(:\n", "routes/auth.py": _AUTH_ROUTE}
    assert _tree(tmp_path, files) == ["routes/auth.py:3"]


# --- the rate-limit signal is read from CODE, not from comments or string literals ---------------

_LOGIN_ROUTE = (
    "@router.post('/login')\n"
    "async def login(creds: dict) -> dict:\n"
    "    return {'ok': True}\n"
)


def _fire_lines(tmp_path: Path, src: str) -> list[str]:
    (tmp_path / "routes.py").write_text(src, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"python", "fastapi"}, python_dirs=["."])
    return [f.location for f in AuthRateLimitAbsentGuard().run(tmp_path, profile)]


@pytest.mark.parametrize(
    "prefix",
    [
        "# TODO: add a throttle here\n",
        "# we should use a limiter, RateLimiter or slowapi later\n",
        "x = 'we should throttle this'\n",
        'DOC = "rate_limit is handled by the gateway"\n',
        '"""Module doc: no RateLimiter yet."""\n',
    ],
)
def test_auth_rate_limit_absent_comment_or_string_mention_still_fires(tmp_path: Path, prefix: str) -> None:
    src = "from fastapi import APIRouter\nrouter = APIRouter()\n" + prefix + _LOGIN_ROUTE
    assert _fire_lines(tmp_path, src) == [f"routes.py:{src[: src.index('@router.post')].count(chr(10)) + 1}"]


@pytest.mark.parametrize(
    "head",
    [
        "from slowapi import Limiter\n",
        "from fastapi_limiter.depends import RateLimiter\n",
        "from app.deps import throttle\n",
    ],
)
def test_auth_rate_limit_absent_real_signal_silences_even_with_comments(tmp_path: Path, head: str) -> None:
    src = "# the limiter and throttle live below\n" + head + "from fastapi import APIRouter\nrouter = APIRouter()\n" + _LOGIN_ROUTE
    assert _fire_lines(tmp_path, src) == []


def test_auth_rate_limit_absent_depends_ratelimiter_in_code_silences(tmp_path: Path) -> None:
    src = (
        "from fastapi import APIRouter, Depends\n"
        "router = APIRouter()\n"
        "# RateLimiter protects this\n"
        "@router.post('/login', dependencies=[Depends(RateLimiter(times=5, seconds=60))])\n"
        "async def login(creds: dict) -> dict:\n"
        "    return {}\n"
    )
    assert _fire_lines(tmp_path, src) == []


def test_auth_rate_limit_absent_finding_unchanged_by_code_view(tmp_path: Path) -> None:
    # Same input as the canary shape: rule, severity, message and location stay as they were.
    src = "from fastapi import APIRouter\nrouter = APIRouter()\n" + _LOGIN_ROUTE
    (tmp_path / "routes.py").write_text(src, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"python", "fastapi"}, python_dirs=["."])
    [f] = AuthRateLimitAbsentGuard().run(tmp_path, profile)
    assert (f.rule, f.severity, f.location) == ("auth-rate-limit-absent/no-rate-limit", "medium", "routes.py:3")
    assert f.message.startswith("This route looks auth-sensitive (login, registration, password ")


# --- additional auth-sensitive route names, matched per path/name segment ------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/verify-email", "/auth/verify", "/forgot-password", "/forgot", "/otp", "/otp/send", "/mfa/enroll",
        "/mfa", "/magic-link", "/magic_link/send", "/resend-verification", "/resend", "/account/activate",
        "/recover", "/users/{user_id}/verify", "/Verify",
    ],
)
def test_auth_rate_limit_absent_new_sensitive_paths_fire(tmp_path: Path, path: str) -> None:
    src = f"from fastapi import APIRouter\nrouter = APIRouter()\n@router.post('{path}')\nasync def h() -> dict:\n    return {{}}\n"
    assert _fire_lines(tmp_path, src) == ["routes.py:3"]


@pytest.mark.parametrize(
    "path",
    ["/forgotten-items", "/verification-docs", "/otpx", "/recovery-codes", "/activated-users", "/mfax",
     "/resent-items", "/magic-linked", "/average", "/dverify"],
)
def test_auth_rate_limit_absent_neighbouring_names_stay_silent(tmp_path: Path, path: str) -> None:
    src = f"from fastapi import APIRouter\nrouter = APIRouter()\n@router.get('{path}')\nasync def list_things() -> dict:\n    return {{}}\n"
    assert _fire_lines(tmp_path, src) == []


def _src(*lines: str) -> str:
    return chr(10).join(lines) + chr(10)


_HEAD = ("from fastapi import APIRouter", "router = APIRouter()")


def test_auth_rate_limit_absent_new_word_in_handler_name_alone_stays_silent(tmp_path: Path) -> None:
    # The new words apply to the route PATH only. A handler named for one of them on a path that is not
    # sensitive stays silent, as it did before.
    for handler in ("verify_email", "resend_code", "mfa_status", "activate_flag", "otp_check"):
        src = _src(*_HEAD, "@router.post('/session')", f"async def {handler}() -> dict:", "    return {}")
        assert _fire_lines(tmp_path, src) == [], handler


def test_auth_rate_limit_absent_webhook_signature_handler_stays_silent(tmp_path: Path) -> None:
    src = _src(
        "from fastapi import FastAPI", "app = FastAPI()", '@app.post("/stripe/webhook")',
        "async def verify_signature() -> dict:", "    return {}",
    )
    assert _fire_lines(tmp_path, src) == []


def test_auth_rate_limit_absent_old_keyword_in_handler_name_still_fires(tmp_path: Path) -> None:
    # Pre-existing behaviour, unchanged: a handler named for an original keyword still counts.
    src = _src(*_HEAD, "@router.post('/session')", "async def login() -> dict:", "    return {}")
    assert _fire_lines(tmp_path, src) == ["routes.py:3"]


def test_auth_rate_limit_absent_new_path_word_finding_is_medium(tmp_path: Path) -> None:
    src = _src(*_HEAD, "@router.post('/verify-email')", "async def h() -> dict:", "    return {}")
    (tmp_path / "routes.py").write_text(src, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"python", "fastapi"}, python_dirs=["."])
    [f] = AuthRateLimitAbsentGuard().run(tmp_path, profile)
    assert f.severity == "medium"


def test_auth_rate_limit_absent_pragma_silences_even_with_throttle_comment(tmp_path: Path) -> None:
    src = _src(
        "# security: allow-unrated-auth-endpoint", "# a throttle lives at the gateway", *_HEAD,
        "@router.post('/login')", "async def login() -> dict:", "    return {}",
    )
    assert _fire_lines(tmp_path, src) == []


def test_auth_rate_limit_absent_unparseable_file_with_throttle_comment_still_fires(tmp_path: Path) -> None:
    src = _src(
        "# throttle?", *_HEAD, "@router.post('/login')", "async def login() -> dict:", "    return {}",
        "def broken(:",
    )
    assert _fire_lines(tmp_path, src) == ["routes.py:4"]


def test_auth_rate_limit_absent_new_names_rate_limited_stay_silent(tmp_path: Path) -> None:
    src = "from slowapi import Limiter\nfrom fastapi import APIRouter\nrouter = APIRouter()\n@router.post('/otp')\nasync def h() -> dict:\n    return {}\n"
    assert _fire_lines(tmp_path, src) == []


# An unbroken word run must not make the segment match re-expand per position. A quadratic match over
# these two 200k-character names takes minutes; the healthy cost is a few milliseconds.
_SEGMENT_BUDGET = register(
    TimingBudget(
        name="auth-rate-limit-absent/segment-pattern-linear",
        seconds=5.0,
        measured=0.01,
        regression=60.0,
        why="the sensitive-segment pattern turned superlinear on a long unbroken name",
    )
)


def test_auth_rate_limit_absent_segment_pattern_is_linear_in_name_length() -> None:
    # An unbroken run of word characters must not make the segment match re-expand per position.
    from agentsec.guards.auth_rate_limit_absent import _is_sensitive_path
    start = time.monotonic()
    assert _is_sensitive_path("/" + "a" * 200_000) is False
    assert _is_sensitive_path("/" + "verify" * 40_000) is False
    assert_within(time.monotonic() - start, _SEGMENT_BUDGET)


# --- beyond FastAPI: Express / Nest / Flask / Django (new rule ids) --------------------------------
_RULE_EXPRESS = "auth-rate-limit-absent/express-no-limiter"
_RULE_NEST = "auth-rate-limit-absent/nest-no-throttler"
_RULE_FLASK = "auth-rate-limit-absent/flask-no-limiter"
_RULE_DJANGO = "auth-rate-limit-absent/django-no-throttle"


def _fw(tmp_path: Path, files: dict[str, str], features: set[str]) -> list[tuple[str, str]]:
    for name, body in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    profile = mkprofile(tmp_path, features=features, python_dirs=["."])
    out = AuthRateLimitAbsentGuard().run(tmp_path, profile)
    return sorted((f.rule or "", f.location.replace("\\", "/")) for f in out)


_EXPRESS_APP = (
    "const express = require('express');\n"
    "const app = express();\n"
    "const api = express.Router();\n"
    "api.post('/forgot-password', sendReset);\n"
    "app.post('/otp/verify', verifyOtp);\n"
    "app.get('/health', ok);\n"
)


def test_express_sensitive_routes_fire(tmp_path: Path) -> None:
    got = _fw(tmp_path, {"server.js": _EXPRESS_APP}, {"javascript", "express"})
    assert got == [(_RULE_EXPRESS, "server.js:4"), (_RULE_EXPRESS, "server.js:5")]


def test_express_applies_without_python(tmp_path: Path) -> None:
    g = AuthRateLimitAbsentGuard()
    assert g.applies(mkprofile(tmp_path, features={"javascript", "express"}))
    assert not g.applies(mkprofile(tmp_path, features={"go"}))


def test_express_route_chain_and_ts_alias_fire(tmp_path: Path) -> None:
    # Bypass shapes: `.route(path).post(...)` chain, a TS type annotation, an aliased router name.
    body = (
        "import express, { Router } from 'express';\n"
        "const authRoutes: Router = Router();\n"
        "authRoutes.route('/login').post(handler);\n"
    )
    assert _fw(tmp_path, {"auth.ts": body}, {"typescript", "express"}) == [(_RULE_EXPRESS, "auth.ts:3")]


def test_express_limiter_anywhere_silences(tmp_path: Path) -> None:
    limiter = (
        "const rateLimit = require('express-rate-limit');\n"
        "module.exports = rateLimit({ windowMs: 60000, max: 5 });\n"
    )
    assert _fw(tmp_path, {"server.js": _EXPRESS_APP, "limiter.js": limiter}, {"express"}) == []


def test_express_limiter_only_in_comment_or_string_does_not_silence(tmp_path: Path) -> None:
    note = "// TODO add express-rate-limit / rateLimit()\nconst msg = 'rateLimit() is missing';\n"
    got = _fw(tmp_path, {"server.js": _EXPRESS_APP, "note.js": note}, {"express"})
    assert [r for r, _ in got] == [_RULE_EXPRESS, _RULE_EXPRESS]


def test_express_client_calls_and_non_route_receivers_are_silent(tmp_path: Path) -> None:
    body = (
        "const express = require('express');\n"
        "const app = express();\n"
        "axios.post('/login', creds);\n"
        "http.post('/forgot-password', body);\n"
        "// app.post('/login', handler)\n"
        "const doc = \"app.post('/login', h)\";\n"
    )
    assert _fw(tmp_path, {"server.js": body}, {"express"}) == []


def test_express_test_path_and_pragma_are_silent(tmp_path: Path) -> None:
    assert _fw(tmp_path, {"tests/server.js": _EXPRESS_APP}, {"express"}) == []
    pragma = "// security: allow-unrated-auth-endpoint\n" + _EXPRESS_APP
    assert _fw(tmp_path / "p", {"server.js": pragma}, {"express"}) == []


def test_express_non_sensitive_names_are_silent(tmp_path: Path) -> None:
    body = _EXPRESS_APP.replace("/forgot-password", "/forgotten-items").replace("/otp/verify", "/docs")
    assert _fw(tmp_path, {"server.js": body}, {"express"}) == []


_NEST_CTRL = (
    "import { Controller, Post, Body } from '@nestjs/common';\n"
    "@Controller('auth')\n"
    "export class AuthController {\n"
    "  @Post('login')\n"
    "  signIn(@Body() dto: Dto) { return this.svc.signIn(dto); }\n"
    "  @Post()\n"
    "  async forgotPassword(@Body() dto: Dto) { return this.svc.forgot(dto); }\n"
    "  @Get('profile')\n"
    "  profile() { return {}; }\n"
    "}\n"
)


def test_nest_path_and_camel_case_method_name_fire(tmp_path: Path) -> None:
    got = _fw(tmp_path, {"auth.controller.ts": _NEST_CTRL}, {"typescript"})
    assert got == [(_RULE_NEST, "auth.controller.ts:4"), (_RULE_NEST, "auth.controller.ts:6")]


def test_nest_throttler_anywhere_silences(tmp_path: Path) -> None:
    module = (
        "import { ThrottlerModule } from '@nestjs/throttler';\n"
        "ThrottlerModule.forRoot([{ ttl: 60000, limit: 5 }]);\n"
    )
    assert _fw(tmp_path, {"auth.controller.ts": _NEST_CTRL, "app.module.ts": module}, {"typescript"}) == []
    per_route = _NEST_CTRL.replace(
        "  @Post('login')", "  @Throttle({ default: { limit: 3, ttl: 60000 } })\n  @Post('login')"
    )
    assert _fw(tmp_path / "t", {"auth.controller.ts": per_route}, {"typescript"}) == []


def test_nest_controller_prefix_makes_routes_sensitive(tmp_path: Path) -> None:
    body = (
        "import { Controller, Post } from '@nestjs/common';\n"
        "@Controller('password-reset')\n"
        "class C {\n  @Post()\n  go() {}\n}\n"
    )
    assert _fw(tmp_path, {"c.ts": body}, {"typescript"}) == [(_RULE_NEST, "c.ts:4")]


_NEST_STACKED = (
    "import { Controller, Get, Post, HttpCode, UseGuards } from '@nestjs/common';\n"
    "@Controller('users')\n"
    "export class UsersController {\n"
    "  @Post()\n"
    "  @HttpCode(200)\n"
    "  async signIn(@Body() dto: Dto) { return this.svc.signIn(dto); }\n"
    "  @Post()\n"
    "  @UseGuards(LocalGuard)\n"
    "  async login(@Req() req: Req) { return req.user; }\n"
    "  @Post()\n"
    "  @UseGuards(\n"
    "    LocalGuard,\n"
    "    CaptchaGuard,\n"
    "  )\n"
    "  @HttpCode(200)\n"
    "  async register(@Body() dto: Dto) { return this.svc.register(dto); }\n"
    "}\n"
)


def test_nest_handler_name_read_past_stacked_decorators(tmp_path: Path) -> None:
    # #1243 review M1: a decorator stacked between the route decorator and the handler
    # (`@HttpCode(200)`, `@UseGuards(...)`, including one whose arguments span lines) used to
    # be read as the handler name, so the sensitive name below it was never seen.
    got = _fw(tmp_path, {"users.controller.ts": _NEST_STACKED}, {"typescript"})
    assert set(got) == {
        (_RULE_NEST, "users.controller.ts:4"),
        (_RULE_NEST, "users.controller.ts:7"),
        (_RULE_NEST, "users.controller.ts:10"),
    }
    assert len(got) == 3


def test_nest_stacked_decorators_on_ordinary_handlers_are_silent(tmp_path: Path) -> None:
    # FP-bait for the widening above: skipping decorators must still land on the real
    # handler name, and an ordinary name stays silent even when a decorator sits between.
    body = (
        "import { Controller, Get, Post, HttpCode, UseGuards } from '@nestjs/common';\n"
        "@Controller('items')\n"
        "export class ItemsController {\n"
        "  @Get()\n"
        "  @HttpCode(200)\n"
        "  listItems() { return []; }\n"
        "  @Post()\n"
        "  @UseGuards(\n"
        "    JwtAuthGuard,\n"
        "  )\n"
        "  createItem(@Body() dto: Dto) { return dto; }\n"
        "}\n"
    )
    assert _fw(tmp_path, {"items.controller.ts": body}, {"typescript"}) == []


def test_nest_stacked_decorators_with_a_throttler_are_silent(tmp_path: Path) -> None:
    # The narrowing direction still holds for the stacked shape: a throttler silences it.
    per_route = _NEST_STACKED.replace("  @HttpCode(200)\n  async signIn", "  @Throttle()\n  async signIn")
    assert "@Throttle()" in per_route
    assert _fw(tmp_path, {"users.controller.ts": per_route}, {"typescript"}) == []


def test_nest_non_nest_decorators_are_silent(tmp_path: Path) -> None:
    body = "import { Post } from 'some-other-lib';\nclass C {\n  @Post('login')\n  go() {}\n}\n"
    assert _fw(tmp_path, {"c.ts": body}, {"typescript"}) == []


_FLASK_APP = (
    "from flask import Flask, Blueprint\n"
    "app = Flask(__name__)\n"
    "bp = Blueprint('auth', __name__)\n"
    "@app.route('/login', methods=['POST'])\n"
    "def do_login():\n"
    "    return ''\n"
    "@bp.route('/session', methods=['POST'])\n"
    "def sign_in():\n"
    "    return ''\n"
    "@app.route('/about')\n"
    "def about():\n"
    "    return ''\n"
)


def test_flask_route_by_path_and_handler_name_fire(tmp_path: Path) -> None:
    got = _fw(tmp_path, {"app.py": _FLASK_APP}, {"python", "flask"})
    assert got == [(_RULE_FLASK, "app.py:4"), (_RULE_FLASK, "app.py:7")]


def test_flask_limiter_anywhere_silences(tmp_path: Path) -> None:
    ext = "from flask_limiter import Limiter\nlimiter = Limiter(key_func=get_ip)\n"
    assert _fw(tmp_path, {"app.py": _FLASK_APP, "ext.py": ext}, {"python", "flask"}) == []


def test_flask_limiter_only_in_docstring_or_comment_does_not_silence(tmp_path: Path) -> None:
    note = '"""Use flask_limiter.Limiter(...) here."""\n# limiter.limit("5/min")\n'
    got = _fw(tmp_path, {"app.py": _FLASK_APP, "note.py": note}, {"python", "flask"})
    assert [r for r, _ in got] == [_RULE_FLASK, _RULE_FLASK]


def test_flask_pragma_and_non_flask_route_are_silent(tmp_path: Path) -> None:
    pragma = "# security: allow-unrated-auth-endpoint\n" + _FLASK_APP
    assert _fw(tmp_path, {"app.py": pragma}, {"python"}) == []
    other = "import bottle\n@thing.route('/login')\ndef f():\n    pass\n"
    assert _fw(tmp_path / "o", {"x.py": other}, {"python"}) == []


_DJANGO_URLS = (
    "from django.urls import path\n"
    "from . import views\n"
    "urlpatterns = [\n"
    "    path('login/', views.login_view),\n"
    "    path('accounts/password-reset/', views.reset),\n"
    "    path('about/', views.about),\n"
    "]\n"
)


def test_django_urlpatterns_fire(tmp_path: Path) -> None:
    got = _fw(tmp_path, {"app/urls.py": _DJANGO_URLS}, {"python", "django"})
    assert got == [(_RULE_DJANGO, "app/urls.py:4"), (_RULE_DJANGO, "app/urls.py:5")]


def test_django_drf_action_url_path_fires(tmp_path: Path) -> None:
    body = (
        "from rest_framework.decorators import action\n"
        "class UserViewSet:\n"
        "    @action(detail=False, methods=['post'], url_path='recover-account')\n"
        "    def recover(self, request):\n"
        "        return None\n"
    )
    assert _fw(tmp_path, {"views.py": body}, {"python"}) == [(_RULE_DJANGO, "views.py:3")]


def test_django_throttle_settings_and_decorators_silence(tmp_path: Path) -> None:
    settings = "REST_FRAMEWORK = {'DEFAULT_THROTTLE_CLASSES': ['rest_framework.throttling.AnonRateThrottle']}\n"
    assert _fw(tmp_path, {"app/urls.py": _DJANGO_URLS, "settings.py": settings}, {"python"}) == []
    view = (
        "from django_ratelimit.decorators import ratelimit\n"
        "@ratelimit(key='ip', rate='5/m')\n"
        "def login_view(r): ...\n"
    )
    assert _fw(tmp_path / "d", {"app/urls.py": _DJANGO_URLS, "views.py": view}, {"python"}) == []
    cls = "class LoginView(APIView):\n    throttle_classes = [LoginThrottle]\n"
    assert _fw(tmp_path / "c", {"app/urls.py": _DJANGO_URLS, "views.py": cls}, {"python"}) == []


def test_django_throttle_in_comment_does_not_silence_and_non_urls_silent(tmp_path: Path) -> None:
    settings = "# DEFAULT_THROTTLE_CLASSES = ['x']\nDEBUG = True\n"
    got = _fw(tmp_path, {"app/urls.py": _DJANGO_URLS, "settings.py": settings}, {"python"})
    assert [r for r, _ in got] == [_RULE_DJANGO, _RULE_DJANGO]
    # A `path(...)` call outside a urlpatterns module is not a route table.
    assert _fw(tmp_path / "n", {"helpers.py": "p = path('login/', x)\n"}, {"python"}) == []


def test_framework_findings_are_medium_not_review_and_fastapi_ids_unchanged(tmp_path: Path) -> None:
    from agentsec.findings import _is_review_finding

    (tmp_path / "server.js").write_text(_EXPRESS_APP, encoding="utf-8")
    (tmp_path / "api.py").write_text(
        "from fastapi import APIRouter\nrouter = APIRouter()\n@router.post('/login')\nasync def f(): ...\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python", "fastapi", "express"}, python_dirs=["."])
    out = AuthRateLimitAbsentGuard().run(tmp_path, profile)
    assert {f.rule for f in out} == {"auth-rate-limit-absent/no-rate-limit", _RULE_EXPRESS}
    assert all(f.severity == "medium" for f in out)
    assert not any(_is_review_finding(f) for f in out)


_JS_BUDGET = register(
    TimingBudget(
        name="auth-rate-limit-absent/js-scan-linear",
        seconds=20.0,
        measured=0.5,
        regression=120.0,
        why="the Express/Nest route scan went superlinear on a large single-line bundle",
    )
)


def test_auth_rate_limit_absent_js_scan_is_linear_on_a_large_file(tmp_path: Path) -> None:
    body = "const express = require('express');\nconst app = express();\n" + ("x = 1; " * 60_000) + "\n"
    (tmp_path / "big.js").write_text(body, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"express"}, python_dirs=["."])
    start = time.monotonic()
    assert AuthRateLimitAbsentGuard().run(tmp_path, profile) == []
    assert_within(time.monotonic() - start, _JS_BUDGET)


def test_framework_rules_new_words_match_the_path_not_the_handler_name(tmp_path: Path) -> None:
    # Webhook FP bait: `verify` in a handler name or middleware is a signature check, not a login.
    express = (
        "const express = require('express');\n"
        "const app = express();\n"
        "app.post('/stripe/webhook', verifySignature, handle);\n"
    )
    nest = (
        "import { Controller, Post } from '@nestjs/common';\n"
        "@Controller('stripe')\n"
        "class W {\n"
        "  @Post('webhook')\n"
        "  verifySignature() {}\n"
        "}\n"
    )
    flask = (
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "@app.route('/stripe/webhook', methods=['POST'])\n"
        "def verify_signature():\n"
        "    return ''\n"
    )
    assert _fw(tmp_path / "e", {"server.js": express}, {"express"}) == []
    assert _fw(tmp_path / "n", {"w.ts": nest}, {"typescript"}) == []
    assert _fw(tmp_path / "f", {"app.py": flask}, {"python"}) == []
    # The same words in the PATH still fire.
    assert _fw(tmp_path / "e2", {"s.js": express.replace("/stripe/webhook", "/verify-email")}, {"express"})


def _nest_ctrl(decorators: str, handler: str) -> str:
    return (
        "import { Controller, Post } from '@nestjs/common';\n"
        "@Controller('items')\n"
        "export class ItemsController {\n"
        "  @Post()\n"
        f"{decorators}"
        f"  {handler}\n"
        "}\n"
    )


def test_nest_heavy_decorator_stack_still_reads_the_handler(tmp_path: Path) -> None:
    # #1243 round-2 L1: the allowance was 20 lines for the whole stack, so a Swagger-heavy handler
    # (several multi-line `@ApiResponse` plus an `@ApiBody` with an inline schema) was missed.
    stack = "  @ApiBody({\n" + "    schema: {},\n" * 22 + "  })\n"
    stack += "".join("  @ApiResponse({\n    status: 200,\n    description: 'ok',\n  })\n" for _ in range(6))
    assert stack.count("\n") > 40
    got = _fw(tmp_path, {"a.controller.ts": _nest_ctrl(stack, "async login() {}")}, {"typescript"})
    assert [loc for _, loc in got] == ["a.controller.ts:4"]
    # FP-bait for the widening: the same stack over an ordinary handler stays silent.
    quiet = tmp_path / "quiet"
    quiet.mkdir()
    assert _fw(quiet, {"b.controller.ts": _nest_ctrl(stack, "async listItems() {}")}, {"typescript"}) == []


def test_nest_decorator_stack_past_the_cap_is_bounded(tmp_path: Path) -> None:
    # The allowance is still a cap: an absurd stack is not read to the end (a quiet miss, bounded).
    stack = "  @Foo()\n" * 200
    assert _fw(tmp_path, {"c.controller.ts": _nest_ctrl(stack, "async login() {}")}, {"typescript"}) == []


def test_nest_blank_and_comment_lines_between_decorators_do_not_hide_the_handler(tmp_path: Path) -> None:
    # #1243 round-2 L2: blank lines and a comment block spent the 3-line handler budget.
    jsdoc = "  /**\n   * Sign in.\n   * Returns a token.\n   */\n"
    for decorators in (jsdoc, "\n\n\n\n", "  // note\n  @HttpCode(200)\n\n  // another\n"):
        got = _fw(tmp_path, {"d.controller.ts": _nest_ctrl(decorators, "async login() {}")}, {"typescript"})
        assert [loc for _, loc in got] == ["d.controller.ts:4"], decorators
        quiet = tmp_path / f"quiet{abs(hash(decorators))}"
        quiet.mkdir()
        assert _fw(quiet, {"e.controller.ts": _nest_ctrl(decorators, "async listItems() {}")}, {"typescript"}) == []


def test_nest_paren_in_a_string_argument_and_comment_between_decorators_fire(tmp_path: Path) -> None:
    # #1243 round-2 L4: pin the edges the fix depends on. A `)` inside a string argument must not
    # unbalance the depth, and a `//` line between decorators must not stop the read.
    for decorators in ("  @Foo('a)b')\n", "  @Foo('a(b')\n", "  // note\n  @HttpCode(200)\n"):
        got = _fw(tmp_path, {"f.controller.ts": _nest_ctrl(decorators, "async login() {}")}, {"typescript"})
        assert [loc for _, loc in got] == ["f.controller.ts:4"], decorators
