"""Guard: frontend XSS / SRI regressions.

Ported from donor `scripts/security/check_frontend_xss.py`. Three checks over the
frontend code + HTML entry points:
  1. `dangerouslySetInnerHTML` without an allow pragma, and its Vue counterpart: a `v-html` (or
     `:innerHTML` / `v-bind:innerHTML`) binding in a `.vue` file. A binding whose expression is a
     string literal, empty, a ternary between two string literals, an i18n call (`$t(...)`,
     `t(...)`), or passes through a sanitizer
     (`DOMPurify.sanitize`, `sanitize(`, `xss(`) stays silent. In a `.vue` file the pragma counts as
     an HTML comment (`<!-- security: allow-dangerous-html -->`) or a `//` comment.
  2. `rehype-raw` without `rehype-sanitize`, or in the wrong order (raw must
     precede sanitize, else the sanitizer is bypassed).
  3. third-party `<script>/<link>` without Subresource Integrity.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .base import CanaryPlant, Guard, iter_files, pragma_line_set, read, rel

_CODE_SUFFIXES = (".ts", ".tsx", ".js", ".jsx")
_ALLOW_PRAGMA = "security: allow-dangerous-html"
_DANGEROUS = re.compile(r"dangerouslySetInnerHTML")
# Vue's raw-HTML bindings; the expression is the quoted attribute value.
_VUE_RAW_HTML = re.compile(r"""(?<![\w-])(?:v-html|(?:v-bind)?:innerHTML)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
# A literal, an i18n lookup with a literal key, or a ternary between two literals renders no
# user input. A sanitizer counts only when the WHOLE expression is one call to it (see
# `_is_sanitizer_call`): `unsanitizedHtml`, `isSanitized ? raw : raw` and `DOMPurify.sanitize(a) + b`
# all still render raw input.
_VUE_SAFE_EXPR = re.compile(
    r"""^\s*(?:'[^']*'|`[^`$]*`|\$?t\(\s*['"][^'"]*['"]\s*\))?\s*$"""
    r"""|^[^?'"]*\?\s*'[^']*'\s*:\s*'[^']*'\s*$""",
)
_SANITIZER_CALL_HEAD = re.compile(
    r"""^\s*(?:(?:DOMPurify|purify|\$sanitize|this\.\$sanitize)\.sanitize|\$?sanitize(?:Html|HTML)?|xss|filterXSS)\s*\(""",
    re.IGNORECASE,
)
# A `<script>`/`<style>` block of an SFC is not template: a `v-html` in a string or CSS comment
# there renders nothing. The tag name ends the token, so a `<style-picker>` component in the
# template is not one. ASCII-only case folding, so an offset is always an offset into the file.
_SFC_BLOCK_OPEN = re.compile(r"<(script|style)(?=[\s>/])", re.I | re.A)
_SFC_BLOCK_CLOSE = {
    "script": re.compile(r"</script(?=[\s>/])", re.I | re.A),
    "style": re.compile(r"</style(?=[\s>/])", re.I | re.A),
}
_SFC_TEMPLATE_CLOSE = re.compile(r"</template\s*>", re.I | re.A)


def _is_sanitizer_call(expr: str) -> bool:
    """True if `expr` is exactly one sanitizer call: the head matches and its parenthesis closes
    at the end of the expression (strings skipped), so nothing raw is concatenated to it."""
    m = _SANITIZER_CALL_HEAD.match(expr)
    if not m:
        return False
    depth, i, quote = 1, m.end(), ""
    while i < len(expr):
        c = expr[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "'\"`":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return not expr[i + 1:].strip()
        i += 1
    return False


def _tag_end(text: str, i: int) -> int:
    """Offset just past the tag whose name starts at `i`: its `>`, or the `<` / end of file that cuts
    it short. Only a quote right after `=` opens an attribute value, so template text such as
    `{{ a<b }} it's` cannot swallow what follows it."""
    n = len(text)
    after_eq = False
    while i < n and text[i] not in "<>":
        c = text[i]
        if c in "\"'" and after_eq:
            close = text.find(c, i + 1)
            i = n if close < 0 else close
            after_eq = False
        elif c == "=":
            after_eq = True
        elif not c.isspace():
            after_eq = False
        i += 1
    return i + 1 if i < n and text[i] == ">" else min(i, n)


def _vue_spans(text: str) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """(comments, blocks) of a `.vue` file: each real `<!-- ... -->`, and each `<script>` / `<style>`
    block with its closer (an unclosed one of either runs to the end).

    One left-to-right scan finds both, so neither can hide in the other: a `<script>` line inside a
    comment opens no block, a `<!--` in script code opens no comment, and a `<!-- -->` in a quoted
    attribute value is an attribute. A block opens where SFC blocks do, first on its line or right
    after another block's closer; a self-closing `<script src="a.js"/>` holds no code."""
    comments: list[tuple[int, int]] = []
    blocks: list[tuple[int, int]] = []
    n, pos = len(text), 0
    at_start = True  # nothing but blanks (or a block's closer) so far on this line
    while (i := text.find("<", pos)) >= 0:
        _, newline, tail = text[pos:i].rpartition("\n")
        at_start = (at_start or bool(newline)) and not tail.strip()
        if text.startswith("<!--", i):
            end = text.find("-->", i + 4)
            pos = n if end < 0 else end + 3
            comments.append((i, pos))
            continue
        if at_start and (m := _SFC_BLOCK_OPEN.match(text, i)) is not None:
            pos = _tag_end(text, m.end())
            if text.endswith("/>", i, pos):
                continue
            closer = _SFC_BLOCK_CLOSE[m.group(1).lower()].search(text, pos)
            gt = text.find(">", closer.end()) if closer else -1
            pos = n if gt < 0 else gt + 1
            blocks.append((i, pos))
            continue
        if (t := _SFC_TEMPLATE_CLOSE.match(text, i)) is not None:
            pos, at_start = t.end(), True
            continue
        at_start = False
        pos = i + 1
        if pos < n and (text[pos].isalpha() or text[pos] == "/"):
            pos = _tag_end(text, pos)
    return comments, blocks


def _blank_spans(text: str, spans: list[tuple[int, int]]) -> str:
    """`text` with each span replaced by its newlines only, so line numbers hold."""
    out, last = [], 0
    for a, b in spans:
        out.append(text[last:a])
        out.append("\n" * text.count("\n", a, b))
        last = b
    out.append(text[last:])
    return "".join(out)


_REHYPE_PLUGINS = re.compile(r"rehypePlugins\s*=\s*\{?\s*\[(?P<body>.*?)\]", re.S)
_HTML_SCRIPT = re.compile(r"<script\b[^>]*\bsrc\s*=\s*[\"'](?P<url>[^\"']+)[\"'][^>]*>", re.I | re.S)
_HTML_LINK = re.compile(r"<link\b[^>]*\bhref\s*=\s*[\"'](?P<url>[^\"']+)[\"'][^>]*>", re.I | re.S)
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_HOST = re.compile(r"^(?:https?:)?//(?P<host>[^/]+)/?", re.I)


def _blank_comments(text: str) -> str:
    return _HTML_COMMENT.sub(lambda m: "\n" * m.group(0).count("\n"), text)


def _html_comment_pragma_lines(text: str, comments: list[tuple[int, int]]) -> set[int]:
    """Lines on which one of the HTML `comments` of a `.vue` file holds the allow pragma.

    Matched through `pragma_line_set` over a same-length view in which only HTML comment text
    survives, so the phrase in an attribute value or text node never counts. A pragma inside a
    multi-line comment reaches the comment's last line, the same as one on its own line."""
    keep = [False] * len(text)
    for a, b in comments:
        for i in range(a, b):
            keep[i] = True
    view = "".join(c if keep[i] or c in "\r\n" else " " for i, c in enumerate(text))
    lines = set(pragma_line_set(_ALLOW_PRAGMA, view, dialect=None))
    first, done = 1, 0
    for a, b in comments:  # a pragma anywhere in a comment covers all its lines
        first += view.count("\n", done, a)  # a running count: from 0 each time is quadratic
        done = a
        span = range(first, first + view.count("\n", a, b) + 1)
        if not lines.isdisjoint(span):
            lines.update(span)
    return lines


def _is_third_party(url: str, first_party: tuple[str, ...]) -> bool:
    if not url.startswith(("http://", "https://", "//")):
        return False
    m = _HOST.match(url)
    if not m:
        return False
    host = m.group("host").split("@")[-1].split(":")[0].lower()
    return not any(host == fp or host.endswith("." + fp) for fp in first_party)


class FrontendXssGuard(Guard):
    id = "frontend-xss"
    title = "Frontend XSS / SRI risk"
    area = "Web & browser"

    canary_plant = CanaryPlant(
        files={
            "frontend/index.html": (
                "<!doctype html>\n"
                "<html>\n"
                "  <head>\n"
                '    <script src="https://cdn.example.com/widget.js"></script>\n'
                "  </head>\n"
                "  <body>\n"
                '    <div id="root"></div>\n'
                '    <script type="module" src="/src/main.tsx"></script>\n'
                "  </body>\n"
                "</html>\n"
            ),
            # frontend/src/Answer.vue: an LLM answer bound with v-html -> frontend-xss/vue-v-html.
            "frontend/src/Answer.vue": (
                '<template>\n'
                '  <div class="answer" v-html="answer.content"></div>\n'
                '</template>\n'
            ),
            "frontend/src/App.tsx": (
                "export function App({ html }: { html: string }) {\n"
                "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
                "}\n"
            ),
        },
        expects=frozenset({
            "frontend-xss/dangerously-set-inner-html",
            "frontend-xss/vue-v-html",
            "frontend-xss/script-no-sri",
        }),
    )

    def __init__(self, first_party: tuple[str, ...] = ()) -> None:
        self.first_party = first_party

    def applies(self, profile: StackProfile) -> bool:
        return "frontend" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        fe = root / profile.frontend_dir if profile.frontend_dir else root
        out: list[Finding] = []
        out += self._dangerous_html(root, fe)
        out += self._rehype_raw(root, fe)
        out += self._sri(root, fe)
        return out

    def _finding(self, sev: Severity, loc: str, msg: str, remediation: str, rule: str) -> Finding:
        return Finding(
            check_id=self.id, severity=sev, title=self.title, location=loc,
            message=msg, remediation=remediation, rule=rule,
            standards=["OWASP:A03", "OWASP-LLM:LLM05"],
        )

    def _dangerous_html(self, root: Path, fe: Path) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(fe, _CODE_SUFFIXES):
            text = read(f)
            pragma_lines = pragma_line_set(_ALLOW_PRAGMA, text, dialect="js")  # comment lines only (#424)
            for i, line in enumerate(text.splitlines()):
                if not _DANGEROUS.search(line):
                    continue
                if i + 1 in pragma_lines or i in pragma_lines:  # this line, or the one above it
                    continue
                out.append(self._finding(
                    "high", f"{rel(root, f)}:{i + 1}",
                    "dangerouslySetInnerHTML renders raw HTML (XSS vector for LLM/user content).",
                    f"Avoid it, or sanitize and add a `// {_ALLOW_PRAGMA}` comment on the line or the one above.",
                    "frontend-xss/dangerously-set-inner-html",
                ))
        for f in iter_files(fe, (".vue",)):
            text = read(f)
            # The pragma is the template's own comment form only: a `//` line is script, and no
            # script line sits directly above a template binding in a single-file component.
            comments, blocks = _vue_spans(text)
            pragma_lines = frozenset(_html_comment_pragma_lines(text, comments))
            # Rendered template only: HTML comments, `<script>` and `<style>` blocks are blanked.
            view = _blank_spans(text, sorted(comments + blocks))
            ln, done = 1, 0
            for m in _VUE_RAW_HTML.finditer(view):
                expr = m.group(1) if m.group(1) is not None else m.group(2)
                if _VUE_SAFE_EXPR.search(expr) or _is_sanitizer_call(expr):
                    continue
                ln += view.count("\n", done, m.start())
                done = m.start()
                if ln in pragma_lines or ln - 1 in pragma_lines:
                    continue
                out.append(self._finding(
                    "high", f"{rel(root, f)}:{ln}",
                    f"`{m.group(0).split('=')[0].strip()}` renders `{expr.strip()[:60]}` as raw HTML "
                    "(Vue's dangerouslySetInnerHTML: an XSS vector for LLM or user content).",
                    "Render it as text (`{{ }}` interpolation), or sanitize it (DOMPurify.sanitize) and add "
                    f"`<!-- {_ALLOW_PRAGMA} -->` on the line or the one above.",
                    "frontend-xss/vue-v-html",
                ))
        return out

    def _rehype_raw(self, root: Path, fe: Path) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(fe, _CODE_SUFFIXES):
            text = read(f)
            if not ("rehypeRaw" in text or "rehype-raw" in text):
                continue
            if not ("rehypeSanitize" in text or "rehype-sanitize" in text):
                out.append(self._finding(
                    "high", rel(root, f),
                    "Uses rehype-raw without rehype-sanitize — raw HTML reaches the DOM unsanitized.",
                    "Add rehypeSanitize after rehypeRaw in rehypePlugins.",
                    "frontend-xss/rehype-raw-unsanitized",
                ))
                continue
            for m in _REHYPE_PLUGINS.finditer(text):
                body = m.group("body")
                raw_at, san_at = body.find("rehypeRaw"), body.find("rehypeSanitize")
                if raw_at != -1 and san_at != -1 and raw_at > san_at:
                    line = text[: m.start()].count("\n") + 1
                    out.append(self._finding(
                        "high", f"{rel(root, f)}:{line}",
                        "rehypeSanitize before rehypeRaw — sanitizer runs before the raw HTML exists, so it's bypassed.",
                        "Order the plugins raw-first: [rehypeRaw, rehypeSanitize].",
                        "frontend-xss/rehype-order",
                    ))
        return out

    def _sri(self, root: Path, fe: Path) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(fe, (".html",)):
            text = _blank_comments(read(f))
            for m in _HTML_SCRIPT.finditer(text):
                tag, url = m.group(0), m.group("url")
                if _is_third_party(url, self.first_party) and "integrity=" not in tag:
                    line = text[: m.start()].count("\n") + 1
                    out.append(self._finding(
                        "medium", f"{rel(root, f)}:{line}",
                        f'Third-party <script src="{url}"> without Subresource Integrity.',
                        "Add an integrity= (SRI) attribute, or self-host the asset.",
                        "frontend-xss/script-no-sri",
                    ))
            for m in _HTML_LINK.finditer(text):
                tag, url = m.group(0), m.group("url")
                is_asset = "stylesheet" in tag.lower() or url.endswith((".css", ".js"))
                if is_asset and _is_third_party(url, self.first_party) and "integrity=" not in tag:
                    line = text[: m.start()].count("\n") + 1
                    out.append(self._finding(
                        "medium", f"{rel(root, f)}:{line}",
                        f'Third-party <link href="{url}"> without Subresource Integrity.',
                        "Add an integrity= (SRI) attribute, or self-host the asset.",
                        "frontend-xss/link-no-sri",
                    ))
        return out
