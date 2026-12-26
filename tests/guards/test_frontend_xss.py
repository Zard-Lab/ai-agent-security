from __future__ import annotations

import pytest

from agentsec.guards.frontend_xss import FrontendXssGuard
from tests._timing import assert_growth
from tests.guards._common import *  # noqa: F401,F403


def test_frontend_dangerous_html(tmp_path: Path) -> None:
    (tmp_path / "C.tsx").write_text("const x = <div dangerouslySetInnerHTML={{__html: y}} />\n", encoding="utf-8")
    prof = mkprofile(tmp_path, features={"frontend"}, frontend_dir=".")
    findings = FrontendXssGuard().run(tmp_path, prof)
    assert any(f.rule == "frontend-xss/dangerously-set-inner-html" for f in findings)

def test_frontend_dangerous_html_pragma_ok(tmp_path: Path) -> None:
    (tmp_path / "C.tsx").write_text(
        "// security: allow-dangerous-html (sanitized upstream)\n"
        "const x = <div dangerouslySetInnerHTML={{__html: clean}} />\n", encoding="utf-8"
    )
    prof = mkprofile(tmp_path, features={"frontend"}, frontend_dir=".")
    assert FrontendXssGuard().run(tmp_path, prof) == []

def test_frontend_rehype_order(tmp_path: Path) -> None:
    (tmp_path / "M.tsx").write_text(
        "const p = <Markdown rehypePlugins={[rehypeSanitize, rehypeRaw]} />\n", encoding="utf-8"
    )
    prof = mkprofile(tmp_path, features={"frontend"}, frontend_dir=".")
    findings = FrontendXssGuard().run(tmp_path, prof)
    assert any(f.rule == "frontend-xss/rehype-order" for f in findings)

def test_frontend_sri(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text('<script src="https://cdn.evil.com/x.js"></script>\n', encoding="utf-8")
    prof = mkprofile(tmp_path, features={"frontend"}, frontend_dir=".")
    findings = FrontendXssGuard(first_party=("example.com",)).run(tmp_path, prof)
    assert any(f.rule == "frontend-xss/script-no-sri" for f in findings)


def test_frontend_dangerous_html_pragma_quoted_in_a_string_above_does_not_opt_out(tmp_path: Path) -> None:
    # #424 E4: the line-or-line-above check reads `pragma_line_set` (comments only), so a string on
    # the line above that quotes the documented `// security: …` form is content, not a pragma.
    (tmp_path / "C.tsx").write_text(
        'const help = "opt out with // security: allow-dangerous-html";\n'
        "const x = <div dangerouslySetInnerHTML={{__html: raw}} />\n",
        encoding="utf-8",
    )
    prof = mkprofile(tmp_path, features={"frontend"}, frontend_dir=".")
    assert len(FrontendXssGuard().run(tmp_path, prof)) == 1


# -- Vue: v-html / :innerHTML ---------------------------------------------------------

def _vue(tmp_path: Path, template: str, script: str = "") -> list[Finding]:
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "Msg.vue").write_text(
        f"<template>\n{template}\n</template>\n<script setup>\n{script}\n</script>\n", encoding="utf-8"
    )
    prof = mkprofile(tmp_path, features={"frontend"}, frontend_dir=".")
    return [f for f in FrontendXssGuard().run(tmp_path, prof) if f.rule == "frontend-xss/vue-v-html"]


@pytest.mark.parametrize("binding", [
    '<div v-html="message.content"></div>',
    "<div v-html='reply'></div>",
    '<span :innerHTML="llmOutput"></span>',
    '<span v-bind:innerHTML="llmOutput"></span>',
    '<div v-html="marked(answer)"></div>',
    "<div v-html=\"open ? answer : 'none'\"></div>",
])
def test_vue_raw_html_binding_fires(tmp_path: Path, binding: str) -> None:
    out = _vue(tmp_path, f"  {binding}")
    assert len(out) == 1 and out[0].severity == "high"
    assert out[0].location.replace("\\", "/") == "src/Msg.vue:2"


@pytest.mark.parametrize("template", [
    # FP-bait: text interpolation, i18n strings, literals, sanitized bindings, a commented-out
    # binding, and a prop merely named like one.
    "  <div>{{ message.content }}</div>",
    "  <p v-html=\"$t('footer.legal')\"></p>",
    "  <p v-html=\"t('about')\"></p>",
    "  <p v-html=\"'<b>static</b>'\"></p>",
    '  <div v-html="DOMPurify.sanitize(answer)"></div>',
    '  <div v-html="sanitizeHtml(answer)"></div>',
    '  <!-- <div v-html="answer"></div> -->',
    '  <my-card :inner-html-label="x" data-v-html="y"></my-card>',
    '  <i v-html=""></i>',
    "  <i v-html=\"open ? 'chevron_left' : 'chevron_right'\"></i>",
])
def test_vue_safe_or_text_bindings_are_silent(tmp_path: Path, template: str) -> None:
    assert _vue(tmp_path, template) == []


def test_vue_pragma_as_html_comment_on_the_line_or_above(tmp_path: Path) -> None:
    same = '  <div v-html="trusted"></div> <!-- security: allow-dangerous-html -->'
    above = '  <!-- security: allow-dangerous-html (server-rendered, sanitized upstream) -->\n  <div v-html="trusted"></div>'
    assert _vue(tmp_path, same) == []
    assert _vue(tmp_path, above) == []


def test_vue_pragma_in_an_attribute_string_does_not_suppress(tmp_path: Path) -> None:
    tpl = '  <div title="security: allow-dangerous-html"></div>\n  <div v-html="answer"></div>'
    assert len(_vue(tmp_path, tpl)) == 1


def test_vue_pragma_two_lines_above_does_not_suppress(tmp_path: Path) -> None:
    tpl = '  <!-- security: allow-dangerous-html -->\n  <hr />\n  <div v-html="answer"></div>'
    assert len(_vue(tmp_path, tpl)) == 1


def test_vue_binding_outside_the_frontend_dir_is_not_read(tmp_path: Path) -> None:
    (tmp_path / "web").mkdir()
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "X.vue").write_text('<template><div v-html="a"></div></template>\n', encoding="utf-8")
    prof = mkprofile(tmp_path, features={"frontend"}, frontend_dir="web")
    assert not [f for f in FrontendXssGuard().run(tmp_path, prof) if f.rule == "frontend-xss/vue-v-html"]


# --- review round 1 ---------------------------------------------------------------------------

@pytest.mark.parametrize("expr", [
    # a sanitizer named in the expression is not a sanitizer applied to it
    "unsanitizedHtml",
    "rawUnsanitized",
    "msg.unsanitized",
    "isSanitized ? raw : raw",
    "DOMPurify.sanitize(a) + b",
    "a + DOMPurify.sanitize(b)",
    "x.purifyFailed",
    "user.xss(foo)",
    "sanitize(a) + f(b)",
    "flag ? x : 'sanitized'",
])
def test_vue_a_name_or_partial_sanitizer_still_fires(tmp_path: Path, expr: str) -> None:
    assert len(_vue(tmp_path, f'  <div v-html="{expr}"></div>')) == 1


@pytest.mark.parametrize("expr", [
    "DOMPurify.sanitize(answer)",
    "DOMPurify.sanitize(answer, { USE_PROFILES: { html: true } })",
    "sanitizeHtml(marked(answer))",
    "xss(answer)",
    "filterXSS(answer)",
])
def test_vue_a_whole_sanitizer_call_is_silent(tmp_path: Path, expr: str) -> None:
    assert _vue(tmp_path, f'  <div v-html="{expr}"></div>') == []


def test_vue_a_comment_inside_an_attribute_value_does_not_suppress(tmp_path: Path) -> None:
    template = '  <div title="<!-- security: allow-dangerous-html -->"></div>\n  <div v-html="answer"></div>'
    assert len(_vue(tmp_path, template)) == 1


def test_vue_a_slash_comment_in_template_text_does_not_suppress(tmp_path: Path) -> None:
    template = '  <p>// security: allow-dangerous-html</p>\n  <div v-html="answer"></div>'
    assert len(_vue(tmp_path, template)) == 1


def test_vue_a_binding_in_script_or_style_is_not_template(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "Msg.vue").write_text(
        "<template>\n  <div>{{ x }}</div>\n</template>\n<script setup>\nconst s = '<div v-html=\"x\">'\n"
        "</script>\n<style>\n/* v-html=\"x\" */\n</style>\n",
        encoding="utf-8",
    )
    prof = mkprofile(tmp_path, features={"frontend"}, frontend_dir=".")
    assert [f for f in FrontendXssGuard().run(tmp_path, prof) if f.rule == "frontend-xss/vue-v-html"] == []


def _vue_file(tmp_path: Path, body: str) -> list[Finding]:
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "Msg.vue").write_text(body, encoding="utf-8")
    prof = mkprofile(tmp_path, features={"frontend"}, frontend_dir=".")
    return [f for f in FrontendXssGuard().run(tmp_path, prof) if f.rule == "frontend-xss/vue-v-html"]


_LOOP_SCRIPT = "<script setup>\nfor (let i=0;i<n;i++) {}\n// don't\n</script>\n"


@pytest.mark.parametrize("template", [
    # a pragma'd binding, and a binding that is only commented out
    "<template>\n<!-- security: allow-dangerous-html -->\n<div v-html=\"x\"></div>\n</template>\n",
    "<template>\n<!-- <div v-html=\"x\"></div> -->\n</template>\n",
    # template text with a `<` and an apostrophe above a pragma'd binding
    "<template>\n<p>{{ a<b ? 1 : 2 }} it's</p>\n<!-- security: allow-dangerous-html -->\n<div v-html=\"x\"></div>\n</template>\n",
])
def test_vue_script_or_text_with_a_less_than_does_not_void_a_comment(tmp_path: Path, template: str) -> None:
    assert _vue_file(tmp_path, _LOOP_SCRIPT + template) == []


@pytest.mark.parametrize("body", [
    # a kebab-case component named `script-*` / `style-*` is a template tag, not a block
    "<template><script-editor v-html=\"x\"/></template>\n<script setup>\nconst a = 1\n</script>\n",
    "<template><style-picker v-html=\"x\"/></template>\n<style>.a{}</style>\n",
    "<script setup>\nconst a = 1\n</script>\n<template><style-picker v-html=\"x\"/></template>\n<style>.a{}</style>\n",
])
def test_vue_a_script_or_style_named_component_still_fires(tmp_path: Path, body: str) -> None:
    assert len(_vue_file(tmp_path, body)) == 1


def test_vue_block_scan_stays_linear_on_unclosed_openers(tmp_path: Path) -> None:
    """Performance pin: the block regex was quadratic on many openers with no closer (29.6 s at 8000)."""

    def scan(n: int) -> None:
        d = tmp_path / str(n)
        d.mkdir(exist_ok=True)
        assert _vue_file(d, "<template>\n" + "<script-x v-html=\"a\"/>\n" * n) != []

    assert_growth(scan, [1000, 2000, 4000, 8000], expected="linear")


def test_vue_template_text_with_a_less_than_and_an_apostrophe_keeps_the_pragma(tmp_path: Path) -> None:
    body = "<template>\n<p>{{ a<b ? 1 : 2 }} it's</p>\n<!-- security: allow-dangerous-html -->\n<div v-html=\"x\"></div>\n</template>\n"
    assert _vue_file(tmp_path, body) == []
    assert len(_vue_file(tmp_path, body.replace("security: allow-dangerous-html", "a note"))) == 1


# --- review round 3: comments and blocks are found in one scan -----------------------------------

_BIND = '<div v-html="x"></div>\n'


@pytest.mark.parametrize("body", [
    # a block opener inside a comment opens nothing, with or without a real block after it
    "<template>\n<!--\n<script>\n-->\n" + _BIND + "</template>\n",
    "<template>\n<!--\n<script>\n-->\n" + _BIND + "</template>\n<script>\nconst a = 1\n</script>\n",
    "<!--\n<style>\n-->\n<template>\n" + _BIND + "</template>\n<style>\n.a{}\n</style>\n",
    # a self-closing block holds no code, so the template after it is still read
    "<template>\n<script src=\"a.js\"/>\n" + _BIND + "</template>\n<script>\n</script>\n",
    # `</script-x` does not close a script, and the real closer still does
    "<script>\nconst a = '</script-x'\n</script>\n<template>\n" + _BIND + "</template>\n",
])
def test_vue_a_block_opener_that_opens_no_block_hides_nothing(tmp_path: Path, body: str) -> None:
    assert len(_vue_file(tmp_path, body)) == 1


@pytest.mark.parametrize("count", [12, 40])
@pytest.mark.parametrize("where", ["script", "template"])
def test_vue_a_letter_whose_lowercase_is_longer_does_not_shift_a_block(
    tmp_path: Path, count: int, where: str,
) -> None:
    """`"\u0130".lower()` is two characters, so offsets into a lowered copy drift past the binding."""
    pad = "\u0130" * count
    if where == "script":
        body = f"<script>\nconst a = '{pad}'\n</script>\n" + _BIND
    else:
        body = f"<p>{pad}</p>\n<script>\nconst a = 1\n</script>\n" + _BIND
    assert len(_vue_file(tmp_path, body)) == 1
    # the other direction: the drift must not expose script code either
    in_script = f"<p>{pad}</p>\n<script>\nconst a = '{pad}<div v-html=\"x\">'\n</script>\n"
    assert _vue_file(tmp_path, in_script) == []


@pytest.mark.parametrize("body", [
    # a comment marker inside script code opens no comment, so a later pragma is still read
    "<script>\nconst a = '<!--'\n</script>\n<template>\n<!-- security: allow-dangerous-html -->\n" + _BIND + "</template>\n",
    # a block that follows another block's closer on the same line is still a block
    "<template><p/></template><script>const s = '<div v-html=\"x\">'</script>\n",
    "<script>\n</script><style>/* v-html=\"x\" */</style>\n",
])
def test_vue_script_code_is_neither_a_comment_nor_template(tmp_path: Path, body: str) -> None:
    assert _vue_file(tmp_path, body) == []


@pytest.mark.parametrize("line", [
    "<!-- a note -->\n",
    "<div v-html=\"x\"></div>\n",
    "<script a\n",
    "<template></template>",
])
def test_vue_scan_stays_linear_on_repeated_shapes(tmp_path: Path, line: str) -> None:
    """Performance pin: a line count from the top of the file for every comment was quadratic."""

    def scan(n: int) -> None:
        d = tmp_path / str(n)
        d.mkdir(exist_ok=True)
        _vue_file(d, line * n)

    assert_growth(scan, [2000, 4000, 8000, 16000], expected="linear")
