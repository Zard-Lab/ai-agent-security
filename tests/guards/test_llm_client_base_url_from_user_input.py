from __future__ import annotations

import pytest

from agentsec.guards.llm_client_base_url_from_user_input import LlmClientBaseUrlFromUserInputGuard
from tests.guards._common import *  # noqa: F401,F403

RULE = "llm-client-base-url-from-user-input/user-controlled-base-url"


def _run(tmp_path: Path, name: str, body: str) -> list:
    (tmp_path / name).write_text(body, encoding="utf-8")
    prof = mkprofile(tmp_path, features={"python", "typescript"}, python_dirs=["."])
    return LlmClientBaseUrlFromUserInputGuard().run(tmp_path, prof)


def test_py_route_body_base_url_fires(tmp_path: Path) -> None:
    # Mined from GHSA-hx55-h48h-7rw9 (custom OpenAI endpoint taken from the node input).
    findings = _run(
        tmp_path,
        "r.py",
        "@app.post('/chat')\n"
        "def chat(body: dict):\n"
        "    return OpenAI(api_key=KEY, base_url=body['base_url'])\n",
    )
    assert [f.rule for f in findings] == [RULE]
    assert findings[0].severity == "high"


def test_py_indirect_name_and_langchain_kwarg_fire(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        "r.py",
        "async def handler(request):\n"
        "    data = await request.json()\n"
        "    url = data.get('endpoint', '').strip()\n"
        "    return ChatOpenAI(model='m', openai_api_base=url)\n",
    )
    assert [f.rule for f in findings] == [RULE]


def test_py_settings_literal_and_non_request_function_silent(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "r.py",
        "@app.post('/chat')\n"
        "def chat(body: dict):\n"
        "    a = OpenAI(api_key=KEY, base_url=settings.OPENAI_BASE_URL)\n"
        "    b = Anthropic(base_url='https://api.anthropic.com')\n"
        "def build(base_url):\n"
        "    return OpenAI(base_url=base_url)\n",
    ) == []


def test_py_validator_in_function_silences(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "r.py",
        "@app.post('/chat')\n"
        "def chat(body: dict):\n"
        "    validate_url(body['base_url'])\n"
        "    return OpenAI(api_key=KEY, base_url=body['base_url'])\n",
    ) == []


def test_py_pragma_silences(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "r.py",
        "# security: allow-llm-client-base-url-from-user-input\n"
        "@app.post('/chat')\n"
        "def chat(body: dict):\n"
        "    return OpenAI(base_url=body['base_url'])\n",
    ) == []


_TS_VULN = (
    "async function init(nodeData) {\n"
    "  const basePath = nodeData.inputs?.basepath as string\n"
    "  const obj = {\n    temperature: 0,\n    configuration: { baseURL: basePath }\n  }\n"
    "  return new ChatOpenAI(obj.configuration ? { configuration: { baseURL: basePath } } : {})\n"
    "}\n"
)


def test_ts_nodedata_input_base_url_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, "node.ts", _TS_VULN)
    assert [f.rule for f in findings] == [RULE]


def test_ts_deny_list_check_or_constant_silent(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "node.ts",
        _TS_VULN.replace("  const obj", "  if (basePath) await checkDenyList(basePath)\n  const obj"),
    ) == []
    assert _run(
        tmp_path,
        "node.ts",
        "function f() { return new ChatOpenAI({ configuration: { baseURL: process.env.OPENAI_BASE } }) }\n",
    ) == []


def test_ts_pragma_silences(tmp_path: Path) -> None:
    assert _run(tmp_path, "node.ts", "// security: allow-llm-client-base-url-from-user-input\n" + _TS_VULN) == []


def test_py_validator_on_a_different_value_does_not_silence(tmp_path: Path) -> None:
    # The validator checks the callback, not the value that becomes base_url.
    findings = _run(
        tmp_path,
        "r.py",
        "@app.post('/chat')\n"
        "def chat(body: dict):\n"
        "    validate_url(body.get('callback'))\n"
        "    return OpenAI(api_key=KEY, base_url=body['base_url'])\n",
    )
    assert len(findings) == 1


def test_py_validator_on_derived_variable_silences(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "r.py",
        "@app.post('/chat')\n"
        "def chat(body: dict):\n"
        "    url = body['base_url']\n"
        "    validate_url(url)\n"
        "    return OpenAI(api_key=KEY, base_url=url)\n",
    ) == []


def test_py_validate_then_assign_form_silences(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "r.py",
        "@app.post('/chat')\n"
        "def chat(body: dict):\n"
        "    base_url = validate_url(body['base_url'])\n"
        "    return OpenAI(api_key=KEY, base_url=base_url)\n",
    ) == []


def test_py_validate_assign_of_a_different_value_still_fires(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        "r.py",
        "@app.post('/chat')\n"
        "def chat(body: dict):\n"
        "    cb = validate_url(body['callback'])\n"
        "    return OpenAI(api_key=KEY, base_url=body['base_url'])\n",
    )
    assert len(findings) == 1


# Round-3 F1: `url = validate_url(x)` silences only when the value reaching the client IS the
# validator's return value: a bare name, assigned on every path to the sink, not reassigned after.
_F1_ROUTE = "@app.post('/chat')\ndef chat(body: dict):\n"


@pytest.mark.parametrize("lines", [
    # reassigned to request input after the validation
    ["url = validate_url(body['u'])", "url = body['base_url']", "return OpenAI(base_url=url)"],
    ["url = validate_url(body['base_url'])", "url = body['base_url']", "return OpenAI(base_url=url)"],
    # the validated name is only part of the value
    ["url = validate_url('http://x')", "return OpenAI(base_url=url + body['base_url'])"],
    # the validation does not run on every path to the sink
    ["url = body['base_url']", "if False:", "    url = validate_url('http://a')", "return OpenAI(base_url=url)"],
    ["url = body['base_url']", "for _ in ():", "    url = validate_url(url)", "return OpenAI(base_url=url)"],
    # lookalike callees are not validators
    ["url = validate_url_format(body['base_url'])", "return OpenAI(base_url=url)"],
    ["url = not_validate_url(body['base_url'])", "return OpenAI(base_url=url)"],
    ["url = get_this_url(body['base_url'])", "return OpenAI(base_url=url)"],
])
def test_py_validated_assignment_that_does_not_reach_the_sink_still_fires(
    tmp_path: Path, lines: list[str]
) -> None:
    body = _F1_ROUTE + "".join(f"    {ln}\n" for ln in lines)
    assert [f.rule for f in _run(tmp_path, "r.py", body)] == [RULE], body


@pytest.mark.parametrize("lines", [
    ["url = validate_url(body['base_url'])", "return OpenAI(base_url=url)"],
    ["url: str = is_safe_url(body['base_url'])", "return OpenAI(base_url=url)"],
    ["try:", "    url = validate_url(body['base_url'])", "except ValueError:", "    raise",
     "return OpenAI(base_url=url)"],
    ["with lock:", "    url = check_deny_list(body['base_url'])", "return OpenAI(base_url=url)"],
    ["if body:", "    url = validate_url(body['base_url'])", "    return OpenAI(base_url=url)"],
])
def test_py_validated_assignment_reaching_the_sink_silences(tmp_path: Path, lines: list[str]) -> None:
    body = _F1_ROUTE + "".join(f"    {ln}\n" for ln in lines)
    assert _run(tmp_path, "r.py", body) == [], body


@pytest.mark.parametrize("lines", [
    ["url = body['base_url']", "if url.startswith('x'):", "    validate_url(url)", "return OpenAI(base_url=url)"],
    ["url = body['base_url']", "c = OpenAI(base_url=url)", "validate_url(url)", "return c"],
])
def test_py_validator_call_that_does_not_guard_the_sink_still_fires(tmp_path: Path, lines: list[str]) -> None:
    body = _F1_ROUTE + "".join(f"    {ln}\n" for ln in lines)
    assert [f.rule for f in _run(tmp_path, "r.py", body)] == [RULE], body


@pytest.mark.parametrize("lines", [
    ["url = body['base_url']", "try:", "    validate_url(url)", "except ValueError:", "    raise",
     "return OpenAI(base_url=url)"],
    ["return OpenAI(base_url=validate_url(body['base_url']))"],
])
def test_py_validator_call_guarding_the_sink_silences(tmp_path: Path, lines: list[str]) -> None:
    body = _F1_ROUTE + "".join(f"    {ln}\n" for ln in lines)
    assert _run(tmp_path, "r.py", body) == [], body


# Round-4: the invariant's edges, both directions.
@pytest.mark.parametrize("lines", [
    # M1: a failed validation that is swallowed does not guard the sink
    ["url = body['base_url']", "try:", "    validate_url(url)", "except ValueError:", "    log.warning('bad')",
     "return OpenAI(base_url=url)"],
    ["url = body['base_url']", "try:", "    url = validate_url(url)", "except ValueError:", "    pass",
     "return OpenAI(base_url=url)"],
    ["url = body['base_url']", "with contextlib.suppress(ValueError):", "    validate_url(url)",
     "return OpenAI(base_url=url)"],
])
def test_py_swallowed_validation_still_fires(tmp_path: Path, lines: list[str]) -> None:
    body = _F1_ROUTE + "".join(f"    {ln}\n" for ln in lines)
    assert [f.rule for f in _run(tmp_path, "r.py", body)] == [RULE], body


@pytest.mark.parametrize("lines", [
    # M2: the validated value, reshaped with literals only
    ["url = validate_url(body['base_url'])", "return OpenAI(base_url=f'{url}/v1')"],
    ["url = validate_url(body['base_url'])", "return OpenAI(base_url=url.rstrip('/'))"],
    ["url = validate_url(body['base_url'])", "return OpenAI(base_url=url + '/v1')"],
    # L1: the guard-clause form
    ["url = body['base_url']", "if not validate_url(url):", "    raise HTTPException(400)",
     "return OpenAI(base_url=url)"],
    # L4: await, a private method, an `_or_raise` name, except*
    ["url = await validate_url(body['base_url'])", "return OpenAI(base_url=url)"],
    ["url = self._validate_url(body['base_url'])", "return OpenAI(base_url=url)"],
    ["url = validate_url_or_raise(body['base_url'])", "return OpenAI(base_url=url)"],
    ["try:", "    url = validate_url(body['base_url'])", "except* ValueError:", "    raise",
     "return OpenAI(base_url=url)"],
])
def test_py_validated_value_reshaped_or_guarded_silences(tmp_path: Path, lines: list[str]) -> None:
    body = _F1_ROUTE.replace("def chat", "async def chat") + "".join(f"    {ln}\n" for ln in lines)
    assert _run(tmp_path, "r.py", body) == [], body


def test_py_validated_value_mixed_with_request_data_still_fires(tmp_path: Path) -> None:
    body = _F1_ROUTE + "    url = validate_url(body['base_url'])\n    return OpenAI(base_url=f'{url}{body[\"p\"]}')\n"
    assert [f.rule for f in _run(tmp_path, "r.py", body)] == [RULE]


# Round-5: a function applied to the validated value is not a second variable (M-1); a handler that
# aborts or exits leaves the function (L-a).
@pytest.mark.parametrize("lines", [
    ["url = validate_url(body['base_url'])", "return OpenAI(base_url=str(url))"],
    ["url = validate_url(body['base_url'])", "return OpenAI(base_url=urljoin(url, '/v1'))"],
    ["url = validate_url(body['base_url'])", "return OpenAI(base_url=urllib.parse.urljoin(url, '/v1'))"],
    ["url = validate_url(body['base_url'])", "return OpenAI(base_url=os.path.join(url, 'v1'))"],
    ["url = validate_url(body['base_url'])", "return OpenAI(base_url=urlparse(url).geturl())"],
    ["url = body['base_url']", "try:", "    validate_url(url)", "except ValueError:", "    abort(400)",
     "return OpenAI(base_url=url)"],
    ["url = body['base_url']", "try:", "    validate_url(url)", "except ValueError:", "    sys.exit(2)",
     "return OpenAI(base_url=url)"],
])
def test_py_function_of_validated_value_or_aborting_handler_silences(tmp_path: Path, lines: list[str]) -> None:
    body = _F1_ROUTE + "".join(f"    {ln}\n" for ln in lines)
    assert _run(tmp_path, "r.py", body) == [], body


@pytest.mark.parametrize("lines", [
    # a second variable is still a second variable, even when it is called
    ["url = validate_url(body['base_url'])", "fmt = body['fmt']", "return OpenAI(base_url=fmt(url))"],
    ["url = validate_url(body['base_url'])", "return OpenAI(base_url=urljoin(url, body['p']))"],
    ["url = validate_url(body['base_url'])", "return OpenAI(base_url=url if url else DEFAULT)"],
])
def test_py_validated_value_combined_with_another_variable_still_fires(tmp_path: Path, lines: list[str]) -> None:
    body = _F1_ROUTE + "".join(f"    {ln}\n" for ln in lines)
    assert [f.rule for f in _run(tmp_path, "r.py", body)] == [RULE], body


# Round-6: a request-shaped name is request data even when it is called (Flask's global `request`);
# only `sys`/`os`/`flask` (or bare) `exit`/`abort` leave the function.
@pytest.mark.parametrize("lines", [
    ["url = validate_url(body['base_url'])", "return OpenAI(base_url=urljoin(url, request.args.get('p')))"],
    ["url = validate_url(body['base_url'])", "return OpenAI(base_url=urljoin(url, request.url_for('x')))"],
    ["url = body['base_url']", "try:", "    validate_url(url)", "except ValueError:", "    stack.exit()",
     "return OpenAI(base_url=url)"],
])
def test_py_global_request_data_or_non_exit_handler_still_fires(tmp_path: Path, lines: list[str]) -> None:
    body = _F1_ROUTE + "".join(f"    {ln}\n" for ln in lines)
    assert [f.rule for f in _run(tmp_path, "r.py", body)] == [RULE], body


def test_py_flask_abort_handler_still_silences(tmp_path: Path) -> None:
    lines = ["url = body['base_url']", "try:", "    validate_url(url)", "except ValueError:", "    flask.abort(400)",
             "return OpenAI(base_url=url)"]
    assert _run(tmp_path, "r.py", _F1_ROUTE + "".join(f"    {ln}\n" for ln in lines)) == []
