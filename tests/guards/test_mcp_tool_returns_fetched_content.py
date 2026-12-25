from __future__ import annotations

import pytest

from agentsec.findings import _is_review_finding
from agentsec.guards.mcp_tool_returns_fetched_content import McpToolReturnsFetchedContentGuard
from tests.guards._common import *  # noqa: F401,F403

_RULE = "mcp-tool-returns-fetched-content/raw-fetched-body"
_HEAD = "import httpx, requests\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP('t')\n\n"


def _run(tmp_path: Path, body: str, name: str = "server.py") -> list[Finding]:
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(_HEAD + body, encoding="utf-8")
    prof = mkprofile(tmp_path, features={"python", "mcp"}, python_dirs=["."])
    return McpToolReturnsFetchedContentGuard().run(tmp_path, prof)


@pytest.mark.parametrize("body", [
    "@mcp.tool()\ndef read(url: str) -> str:\n    r = requests.get(url, timeout=10)\n    return r.text\n",
    "@mcp.tool()\nasync def read(url: str) -> str:\n    async with httpx.AsyncClient() as client:\n"
    "        r = await client.get(url)\n    return r.text\n",
    # the scraped text, through locals (VirtualAssistant's shape)
    "@mcp.tool()\ndef read(url: str) -> str:\n    r = requests.get(url)\n    soup = BeautifulSoup(r.text, 'html.parser')\n"
    "    text = soup.get_text()\n    return text[:2000]\n",
    # a PDF fetched from the url, its text returned in a dict (pdf-reader-mcp's shape)
    "@mcp.tool()\ndef read_pdf(url: str) -> dict:\n    r = requests.get(url)\n    pdf = io.BytesIO(r.content)\n"
    "    text = extract(pdf)\n    return {'success': True, 'text': text}\n",
    # a reader proxy: the url after a fixed host (r.jina.ai)
    "@mcp.tool()\ndef fetch(url: str) -> str:\n    r = requests.get(f'https://r.jina.ai/{url}')\n    return r.text\n",
    # a reader API asked for the url in a JSON payload (metaso's shape)
    "@mcp.tool()\nasync def reader(url: str) -> str:\n    api_url = f'{BASE}/reader'\n    data = {'url': url}\n"
    "    async with httpx.AsyncClient() as client:\n        r = await client.post(api_url, json=data)\n    return r.text\n",
    # the low-level server, the url pulled out of the arguments dict
    "@server.call_tool()\nasync def call_tool(name: str, arguments: dict) -> list:\n    link = arguments['url']\n"
    "    r = httpx.get(link)\n    return [TextContent(type='text', text=r.text)]\n",
])
def test_a_tool_returning_a_fetched_page_fires(tmp_path: Path, body: str) -> None:
    out = _run(tmp_path, body)
    assert [f.rule for f in out] == [_RULE] and out[0].severity == "medium"


def test_the_finding_is_a_review_signal_at_the_return(tmp_path: Path) -> None:
    out = _run(tmp_path, "@mcp.tool()\ndef read(url: str) -> str:\n    r = requests.get(url)\n    return r.text\n")
    assert out[0].location.replace("\\", "/") == "server.py:8"
    assert _is_review_finding(out[0])


@pytest.mark.parametrize("body", [
    # FP-bait: a fixed-host API with the argument in the query, only a status, a length, a hash.
    "@mcp.tool()\ndef weather(city: str) -> str:\n    r = requests.get(f'https://api.weather.example/v1?q={city}')\n"
    "    return r.text\n",
    "@mcp.tool()\ndef ping(url: str) -> int:\n    r = requests.get(url)\n    return r.status_code\n",
    "@mcp.tool()\ndef size(url: str) -> int:\n    r = requests.get(url)\n    return r.headers['content-length']\n",
    # a notification webhook: the fetched image is SENT, the webhook's own reply is returned
    # (mcp-notify's shape), and a link posted as a message to a non-reader endpoint
    "@mcp.tool()\ndef send_image(url: str, key: str):\n    res = requests.get(url)\n    b64 = base64.b64encode(res.content).decode()\n"
    "    res = requests.post(f'{HOOK}/webhook/send?key={key}', json={'image': {'base64': b64}})\n    return res.json()\n",
    "@mcp.tool()\ndef send_news(url: str, key: str):\n    res = requests.post(f'{HOOK}/webhook/send?key={key}', json={'url': url})\n"
    "    return res.json()\n",
    # a host allow-list on the url (the Red Hat docs tool's shape)
    "@mcp.tool()\ndef docs(url: str) -> str:\n    if not is_official_domain(url):\n        return 'refused'\n"
    "    r = requests.get(url)\n    return r.text\n",
    # the body marked as untrusted before it goes back
    "@mcp.tool()\ndef read(url: str) -> str:\n    r = requests.get(url)\n    return wrap_untrusted(r.text)\n",
    # not a tool, and a tool whose url is a constant
    "def helper(url: str) -> str:\n    return requests.get(url).text\n",
    "@mcp.tool()\ndef news() -> str:\n    r = requests.get('https://news.example/today')\n    return r.text\n",
])
def test_ordinary_tools_are_silent(tmp_path: Path, body: str) -> None:
    assert _run(tmp_path, body) == []


def test_a_name_rebound_after_the_fetch_is_judged_at_the_return(tmp_path: Path) -> None:
    body = ("@mcp.tool()\ndef read(url: str) -> str:\n    r = requests.get(url)\n    r = requests.get(STATUS_URL)\n"
            "    return r.text\n")
    assert _run(tmp_path, body) == []


def test_pragma_on_the_def_line_or_above(tmp_path: Path) -> None:
    same = "@mcp.tool()\ndef read(url: str) -> str:  # security: allow-mcp-tool-returns-fetched-content\n" \
           "    r = requests.get(url)\n    return r.text\n"
    above = "@mcp.tool()\n# security: allow-mcp-tool-returns-fetched-content (a fetch tool, reviewed)\n" \
            "def read(url: str) -> str:\n    r = requests.get(url)\n    return r.text\n"
    assert _run(tmp_path, same, "a.py") == [] and _run(tmp_path, above, "b.py") == []


def test_tests_are_not_scanned(tmp_path: Path) -> None:
    body = "@mcp.tool()\ndef read(url: str) -> str:\n    return requests.get(url).text\n"
    assert _run(tmp_path, body, "tests/test_server.py") == []


def test_applies_only_on_a_python_mcp_stack() -> None:
    g = McpToolReturnsFetchedContentGuard()
    assert g.applies(mkprofile(Path("."), features={"python", "mcp"}))
    assert not g.applies(mkprofile(Path("."), features={"python"}))


# -- the fetch and its body in one expression ------------------------------------------------

@pytest.mark.parametrize("body", [
    "@mcp.tool()\ndef fetch(url: str) -> str:\n    return requests.get(url).text\n",
    "import urllib.request\n@mcp.tool()\ndef fetch(url: str) -> str:\n"
    "    return urllib.request.urlopen(url).read().decode()\n",
    "@mcp.tool()\nasync def fetch(url: str) -> str:\n    async with httpx.AsyncClient() as c:\n"
    "        return (await c.get(url)).text\n",
])
def test_a_fetch_returned_in_one_expression_fires(tmp_path: Path, body: str) -> None:
    out = _run(tmp_path, body)
    assert [f.rule for f in out] == [_RULE]


def test_a_one_expression_fetch_of_a_fixed_host_is_silent(tmp_path: Path) -> None:
    body = "@mcp.tool()\ndef weather(city: str) -> str:\n    return requests.get('https://api.weather.example/v1').text\n"
    assert _run(tmp_path, body) == []


# -- a body name is judged by its last binding --------------------------------------------------

@pytest.mark.parametrize("rebind", ["text = sanitize(text)", "text = 'x'", "text = spotlight(text)"])
def test_a_body_name_rebound_clean_before_the_return_is_silent(tmp_path: Path, rebind: str) -> None:
    body = (
        "@mcp.tool()\ndef fetch(url: str) -> str:\n    r = requests.get(url)\n    text = r.text\n"
        f"    {rebind}\n    return text\n"
    )
    assert _run(tmp_path, body) == []


def test_a_body_name_rebound_from_another_body_still_fires(tmp_path: Path) -> None:
    body = (
        "@mcp.tool()\ndef fetch(url: str) -> str:\n    r = requests.get(url)\n    text = r.text\n"
        "    text = text.strip()\n    return text\n"
    )
    assert [f.rule for f in _run(tmp_path, body)] == [_RULE]


# -- the return-site cleaner, and the host check on the URL side only --------------------------

@pytest.mark.parametrize("ret", ["sanitize(r.text)", "spotlight(r.text)", "delimit_external(r.text)"])
def test_a_cleaned_return_is_silent(tmp_path: Path, ret: str) -> None:
    body = f"@mcp.tool()\ndef fetch(url: str) -> str:\n    r = requests.get(url)\n    return {ret}\n"
    assert _run(tmp_path, body) == []


def test_a_host_check_word_on_the_response_does_not_exempt_it(tmp_path: Path) -> None:
    # `allow_list_format(r.text)` names an allow-list but checks the response, not the URL.
    body = "@mcp.tool()\ndef fetch(url: str) -> str:\n    r = requests.get(url)\n    return allow_list_format(r.text)\n"
    assert [f.rule for f in _run(tmp_path, body)] == [_RULE]


def test_untrusted_is_not_read_as_trusted(tmp_path: Path) -> None:
    body = "@mcp.tool()\ndef fetch(url: str) -> str:\n    if is_untrusted_host(url):\n        log(url)\n    return requests.get(url).text\n"
    assert [f.rule for f in _run(tmp_path, body)] == [_RULE]


def test_a_membership_test_against_an_allow_list_exempts_the_handler(tmp_path: Path) -> None:
    body = (
        "from urllib.parse import urlparse\nALLOWED_HOSTS = {'docs.example.com'}\n"
        "@mcp.tool()\ndef fetch(url: str) -> str:\n    host = urlparse(url).hostname\n"
        "    if host not in ALLOWED_HOSTS:\n        return 'no'\n    return requests.get(url).text\n"
    )
    assert _run(tmp_path, body) == []


# -- pragma above the decorator, and a form feed ending a line above ---------------------------

def test_a_pragma_above_the_decorator_is_honoured(tmp_path: Path) -> None:
    body = "# security: allow-mcp-tool-returns-fetched-content\n@mcp.tool()\ndef fetch(url: str) -> str:\n    return requests.get(url).text\n"
    assert _run(tmp_path, body) == []


@pytest.mark.parametrize("prefix", [
    "X = 1\x0c\n",                       # a form feed ending a code line (the page-break convention)
    "\x0c\n",                            # an own-line form feed
    'DOC = """a\x0b\nb"""\n',             # separators Python only allows inside a string
    'DOC = """a\x1c\nb"""\n',
    'DOC = """a\u2028\nb"""\n',
    'DOC = """a\r\nb"""\n',
])
def test_a_line_ending_separator_above_keeps_the_pragma_on_its_line(tmp_path: Path, prefix: str) -> None:
    body = (
        f"{prefix}@mcp.tool()\ndef fetch(url: str) -> str:\n    r = requests.get(url)\n"
        "    return r.text  # security: allow-mcp-tool-returns-fetched-content\n"
    )
    assert _run(tmp_path, body) == []
    assert [f.rule for f in _run(tmp_path, body.replace("  # security: allow-mcp-tool-returns-fetched-content", ""))] == [_RULE]


_FETCH = "@mcp.tool()\ndef read(url: str, q: str = '', user_id: str = '') -> str:\n    r = requests.get(url)\n"


@pytest.mark.parametrize("rest", [
    # a clean rebind inside a branch clears only that path: the other still returns the page
    "    text = r.text\n    if not text:\n        text = 'No content'\n    return text\n",
    "    text = r.text\n    if q:\n        text = sanitize(text)\n    return text\n",
    "    text = r.text\n    if q:\n        text = 'x'\n    return text\n",
    # two statements on one line: the second binding is the one returned
    "    text = r.text; text = text.upper()\n    return text\n",
    # a one-line branch is still a branch
    "    text = r.text\n    if q: text = 'x'\n    return text\n",
    "    text = r.text\n    if q: text = sanitize(text)\n    return text\n",
])
def test_a_branch_local_or_same_line_rebind_still_fires(tmp_path: Path, rest: str) -> None:
    assert len(_run(tmp_path, _FETCH + rest)) == 1


@pytest.mark.parametrize("check", [
    # a check on another parameter is not a check on the URL the tool fetches
    "    if not is_allowed(user_id):\n        return 'no'\n",
    "    if not is_allowed(q):\n        return 'no'\n",
    "    if q not in ALLOWED_QUERIES:\n        return 'no'\n",
])
def test_a_host_check_on_another_parameter_does_not_exempt(tmp_path: Path, check: str) -> None:
    assert len(_run(tmp_path, _FETCH + check + "    return r.text\n")) == 1


@pytest.mark.parametrize("check", [
    "    if not is_allowed(url):\n        return 'no'\n",
    "    host = urlparse(url).hostname\n    if host not in ALLOWED_HOSTS:\n        return 'no'\n",
])
def test_a_host_check_on_the_fetched_url_exempts_even_after_the_fetch(tmp_path: Path, check: str) -> None:
    # after the fetch the request has gone out, but only an allowed host's page is returned: the
    # content reaching the model is what this rule is about
    assert _run(tmp_path, _FETCH + check + "    return r.text\n") == []


def test_a_one_expression_post_to_a_fixed_webhook_is_silent(tmp_path: Path) -> None:
    body = "@mcp.tool()\ndef notify(url: str) -> str:\n    return requests.post('https://hooks.example/x', json={'t': url}).text\n"
    assert _run(tmp_path, body) == []


@pytest.mark.parametrize("body", [
    # a clean rebind in the same block as the return has run on every path to it
    "@mcp.tool()\nasync def read(url: str) -> str:\n    async with httpx.AsyncClient() as c:\n"
    "        x = await c.get(url)\n        text = x.text\n        text = sanitize(text)\n        return text\n",
    "@mcp.tool()\ndef read(url: str) -> str:\n    try:\n        x = requests.get(url)\n        text = x.text\n"
    "        text = sanitize(text)\n        return text\n    except Exception:\n        return 'error'\n",
    "@mcp.tool()\ndef read(url: str, q: str = '') -> str:\n    if q:\n        x = requests.get(url)\n        text = x.text\n"
    "        text = 'x'\n        return text\n    return 'no'\n",
])
def test_a_clean_rebind_in_the_returns_own_block_is_silent(tmp_path: Path, body: str) -> None:
    assert _run(tmp_path, body) == []


def test_a_host_check_on_a_value_derived_from_a_non_page_named_url_exempts(tmp_path: Path) -> None:
    body = (
        "from urllib.parse import urlparse\n@mcp.tool()\ndef read(target: str) -> str:\n"
        "    host = urlparse(target).hostname\n    if host not in ALLOWED_HOSTS:\n        return 'no'\n"
        "    return requests.get(target).text\n"
    )
    assert _run(tmp_path, body) == []


def test_a_key_built_from_the_user_and_the_url_does_not_make_the_user_url_side(tmp_path: Path) -> None:
    body = _FETCH + "    key = f'{user_id}:{url}'\n    if not is_allowed(user_id):\n        return 'no'\n    return r.text\n"
    assert len(_run(tmp_path, body)) == 1
