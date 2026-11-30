from __future__ import annotations

from agentsec.guards.js_python_source_interpolation import JsPythonSourceInterpolationGuard
from tests.guards._common import *  # noqa: F401,F403

RULE = "js-python-source-interpolation/interpolated-python-source"


def _run(tmp_path: Path, src: str, name: str = "agent.ts") -> list:
    (tmp_path / name).write_text(src, encoding="utf-8")
    return JsPythonSourceInterpolationGuard().run(tmp_path, mkprofile(tmp_path, features={"typescript"}))


def test_template_python_via_variable_into_pyodide_fires(tmp_path: Path) -> None:
    # Mined from the Flowise CSV agent advisory family (GHSA-4j8x-x6v7-w9rq).
    findings = _run(
        tmp_path,
        "async function load(pyodide, base64String) {\n"
        "  const code = `\n"
        "import base64\n"
        "base64_string = \"${base64String}\"\n"
        "`\n"
        "  return await pyodide.runPythonAsync(code)\n"
        "}\n",
    )
    assert [f.rule for f in findings] == [RULE]
    assert findings[0].severity == "high"


def test_inline_argument_and_python_dash_c_fire(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        "async function a(py, q) {\n"
        "  return await py.runPythonAsync(`import os\\nprint(\"${q}\")`)\n"
        "}\n"
        "function b(q) { return execSync(`python3 -c \"print('${q}')\"`) }\n",
    )
    assert [f.rule for f in findings] == [RULE, RULE]


def test_globals_and_json_stringify_are_silent(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "async function a(py, q) {\n"
        "  py.globals.set('q', q)\n"
        "  return await py.runPython(`import os\\nprint(q)`)\n"
        "}\n"
        "async function b(py, q) {\n"
        "  const code = `import json\\nq = json.loads(${JSON.stringify(q)})`\n"
        "  return await py.runPython(code)\n"
        "}\n",
    ) == []


def test_python_looking_template_without_python_sink_is_silent(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "function f(q) {\n  const msg = `import os ${q}`\n  console.log(msg)\n}\n",
    ) == []


def test_pragma_silences(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "// security: allow-js-python-source-interpolation\n"
        "async function a(py, q) {\n  return await py.runPython(`import os\\nprint(\"${q}\")`)\n}\n",
    ) == []


def test_string_cast_is_not_an_escape(tmp_path: Path) -> None:
    # String(x) does not escape quotes or newlines, so it must not count as a safe interpolation.
    findings = _run(
        tmp_path,
        "async function a(py, userText) {\n"
        "  return await py.runPythonAsync(`q = \"${String(userText)}\"\nprint(q)`)\n"
        "}\n",
    )
    assert [f.rule for f in findings] == [RULE]


def test_numeric_and_boolean_casts_stay_silent(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "async function a(py, n, flag) {\n"
        "  return await py.runPythonAsync(`x = ${Number(n)}\nok = ${Boolean(flag)}`)\n"
        "}\n",
    ) == []
