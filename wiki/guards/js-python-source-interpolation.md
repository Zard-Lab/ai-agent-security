---
type: Guard
title: "js-python-source-interpolation"
description: "JS/TS template literal with ${} interpolation evaluated as Python source."
timestamp: "2026-11-21T00:00:00Z"
guard_id: "js-python-source-interpolation"
checklist_section: ["3b"]
standards: ["OWASP:A03", "CWE-94"]
---

# JS/TS template literal with ${} interpolation evaluated as Python source

_Author — 2026-11-21_

---

## The threat

**CWE-94, OWASP:A03.** `pyodide.runPythonAsync(` followed by a template literal such as
`base64_string = "${base64String}"` pastes JavaScript values into Python source and then evaluates it. A value
containing a quote or a newline closes the string literal and the rest runs as Python statements. **Who reaches
it:** whoever controls the interpolated value (an uploaded file, a user question). **To what effect:** code
execution inside the Pyodide runtime or the spawned `python` process. Mined from the Flowise CSV agent advisory
family (GHSA-4j8x-x6v7-w9rq and siblings). `js-code-injection` knows `eval`, `new Function` and `vm.run*`, but no
Python sink.

## Detection design

1. **`applies()`** — javascript or typescript.
2. **Template literals** (backtick strings) that look like Python (an `import`, `from x import`, `def`, `print(`,
   `for x in` line, a `pd.`/`np.`/`os.`/`sys.`/`json.`/`csv.`/`base64.` call, or `python -c`) and contain a
   `${...}` interpolation. Interpolations that are only `JSON.stringify(...)`, `Number(...)`, `parseInt(...)`,
   `parseFloat(...)` or `Boolean(...)` do not count. `String(...)` does count: it only stringifies the value
   and does not escape it.
3. **Sink.** The template is an argument of `runPython` / `runPythonAsync` / `runString`, or of
   `exec/execSync/spawn/spawnSync/execFile` together with `python`, or it is assigned to a `const` that is later
   the first argument of such a call (or of a process call containing `python` and `-c`) in the same file.
4. **Opt-out** — `// security: allow-js-python-source-interpolation` anywhere in the file.
5. **Severity / rule / standards** — HIGH, `js-python-source-interpolation/interpolated-python-source`,
   `["OWASP:A03", "CWE-94"]`.

## When NOT to flag

- Constant Python source with data passed by `pyodide.globals.set(...)`.
- Values passed through `JSON.stringify` and parsed in Python.
- A Python-looking template that never reaches a Python sink.

## Tests

| Test | What it checks |
|---|---|
| `test_template_python_via_variable_into_pyodide_fires` | Planted: the CSV agent shape (**verified_by**). |
| `test_inline_argument_and_python_dash_c_fire` | Bypass: inline argument and `python3 -c`. |
| `test_globals_and_json_stringify_are_silent` | FP-bait: globals and `JSON.stringify`. |
| `test_python_looking_template_without_python_sink_is_silent` | FP-bait: no Python sink. |
| `test_pragma_silences` | Pragma. |

## Known bypasses

- Python built by string concatenation rather than a template literal.
- A template defined in one module and run in another.
- `JSON.stringify` output is treated as safe, which holds for strings but not for values later placed
  unquoted into Python source.

## What this guard does NOT prove

A silent guard does not prove Python execution is safe, only that no interpolated Python template reaches the
known Python-running sinks in the same file.

# Citations

[1] agentsec checklist item `3b-eval-exec-injection` (§3b)
[2] OWASP:A03
