"""Guard: a JS/TS template literal holding Python source with `${}` interpolation runs as Python (§3b).

`pyodide.runPythonAsync(`base64_string = "${base64String}" ...`)` pastes JavaScript values into Python
source text and then evaluates it. Any interpolated value that holds a quote, a newline or `\\n` followed
by Python statements breaks out of the string literal and runs as code: a CSV agent that embedded the
uploaded file's content or the user's question this way gave remote code execution (Flowise CSV Agent
family, GHSA-4j8x-x6v7-w9rq and siblings). `js-code-injection` knows `eval`, `new Function` and `vm.run*`
but no Python sink.

Fires HIGH when a template literal that looks like Python source (an `import`/`def`/`print(` line, or a
`pd.`/`np.`/`os.`/`sys.` call) contains a `${...}` interpolation and reaches, directly or through a
`const code = \\`...\\`` variable in the same file:

  * `pyodide.runPython(` / `runPythonAsync(` (any receiver);
  * `PythonShell.runString(` / `.runString(`;
  * `exec/execSync/spawn/spawnSync/execFile` with `python` and `-c`.

Interpolations that are only `JSON.stringify(...)`, `Number(...)`, `parseInt(...)` or `Boolean(...)`
of a value are quiet. Passing data through `pyodide.globals.set("data", x)` and running constant code is
the fix and never fires. Suppress an audited case with `// security: allow-js-python-source-interpolation`.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    comment_view,
    is_nonproduct_path,
    iter_files,
    pragma_present,
    read,
    rel,
    strip_js_comments,
)

_PRAGMA = "security: allow-js-python-source-interpolation"
_STANDARDS = ["OWASP:A03", "CWE-94"]
_RULE = "js-python-source-interpolation/interpolated-python-source"
_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")

_TEMPLATE = re.compile(r"`(?P<body>(?:[^`\\]|\\.)*)`", re.DOTALL)
_INTERP = re.compile(r"\$\{(?P<expr>[^}]*)\}")
_PY_LOOKING = re.compile(
    r"(?:^|\n)[ \t]*(?:import\s+\w|from\s+\w+\s+import\b|def\s+\w+\s*\(|print\s*\(|for\s+\w+\s+in\s)"
    r"|\b(?:pd|np|os|sys|json|csv|io|base64|subprocess)\.\w+\s*\("
    r"|\bpython3?\s+-c\b"
)
_SAFE_INTERP = re.compile(r"^\s*(?:JSON\.stringify|Number|parseInt|parseFloat|Boolean)\s*\(")
_SINK_CALL = re.compile(
    r"\.runPython(?:Async)?\s*\(|\brunPython(?:Async)?\s*\(|\.runString\s*\(|\brunString\s*\("
)
_PROC_CALL = re.compile(r"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(")
_ASSIGN = re.compile(r"\b(?:const|let|var)\s+(\w+)\s*(?::[^=]+)?=\s*$")


_WORD = re.compile(r"[\w$]+")


def _has_word(name: str, text: str) -> bool:
    """`name` appears in `text` as a whole identifier (no per-name regex is compiled)."""
    return name in _WORD.findall(text)


_FIRST_WORD = re.compile(r"\s*([\w$]+)")


def _first_word(text: str) -> str | None:
    m = _FIRST_WORD.match(text)
    return m.group(1) if m else None


def _interpolates_unsafely(body: str) -> bool:
    exprs = [m.group("expr") for m in _INTERP.finditer(body)]
    return bool(exprs) and any(not _SAFE_INTERP.match(e) for e in exprs)


class JsPythonSourceInterpolationGuard(Guard):
    id = "js-python-source-interpolation"
    title = "JS/TS template literal with ${} interpolation evaluated as Python source"
    area = "Code safety"

    canary_plant = CanaryPlant(
        files={
            "csv_agent_pyodide.ts": (
                "export async function load(pyodide: any, base64String: string) {\n"
                "  const code = `\n"
                "import base64\n"
                "import pandas as pd\n"
                "base64_string = \"${base64String}\"\n"
                "df = pd.read_csv(base64.b64decode(base64_string))\n"
                "`\n"
                "  return await pyodide.runPythonAsync(code)\n"
                "}\n"
            ),
        },
        expects=frozenset({_RULE}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "javascript" in profile.features or "typescript" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, _SUFFIXES):
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            text = read(f)
            if "`" not in text or "${" not in text:
                continue
            if pragma_present(_PRAGMA, text, dialect="js"):
                continue
            out.extend(self._scan(root, f, text))
        return out

    def _scan(self, root: Path, f: Path, text: str) -> list[Finding]:
        code = strip_js_comments(text)
        out: list[Finding] = []
        if not (_SINK_CALL.search(code) or _PROC_CALL.search(code)):
            return out
        view = comment_view(text, "js").splitlines()
        for m in _TEMPLATE.finditer(code):
            body = m.group("body")
            if not _PY_LOOKING.search(body) or not _interpolates_unsafely(body):
                continue
            start_line = code.count("\n", 0, m.start()) + 1
            if _PRAGMA in "\n".join(view[max(0, start_line - 2) : start_line + body.count("\n") + 1]):
                continue
            if not self._reaches_sink(code, m):
                continue
            out.append(Finding(
                check_id=self.id,
                severity="high",
                title=self.title,
                location=f"{rel(root, f)}:{start_line}",
                message=(
                    "A template literal containing Python source interpolates JavaScript values with "
                    "`${...}` and is then evaluated as Python. A value with a quote or a newline closes "
                    "the Python string literal and the rest runs as Python statements, so request or file "
                    "data reaching it is remote code execution."
                ),
                remediation=(
                    "Keep the Python source constant and pass data in as values: "
                    "`pyodide.globals.set('data', value)` then run fixed code, or `JSON.stringify` the "
                    "value into a variable the code parses. Suppress an audited case with "
                    "`// security: allow-js-python-source-interpolation`."
                ),
                rule=_RULE,
                standards=list(_STANDARDS),
            ))
        return out

    @staticmethod
    def _reaches_sink(code: str, m: re.Match[str]) -> bool:
        # (a) the template is itself an argument: `...runPython(\`...\`)` / `exec(\`python -c ...\`)`
        before = code[max(0, m.start() - 120) : m.start()]
        if _SINK_CALL.search(before[-60:]) or (_PROC_CALL.search(before[-60:]) and "python" in m.group("body")):
            return True
        # (b) assigned to a name that is later passed to a sink call in the same file
        am = _ASSIGN.search(code[max(0, m.start() - 80) : m.start()])
        if am is None:
            return False
        name = am.group(1)
        after = code[m.end() :]
        for sm in _SINK_CALL.finditer(after):
            if _first_word(after[sm.end() :]) == name:
                return True
        for pm in _PROC_CALL.finditer(after):
            tail = after[pm.end() : pm.end() + 200]
            if _has_word(name, tail) and re.search(r"python3?", tail) and "-c" in tail:
                return True
        return False
