---
type: Guard
title: "sandbox-evasion-exit"
description: "Code exits when it detects a debugger, a VM or an analysis sandbox."
timestamp: "2026-12-23T00:00:00Z"
guard_id: "sandbox-evasion-exit"
checklist_section: ["8"]
standards: ["OWASP:A08", "CWE-506"]
---

# Code exits when it detects a debugger, a VM or an analysis sandbox

Malicious packages check whether they are being analysed before they act: a debugger attached, a
virtual machine or a malware sandbox underneath. Finding one, they quit, so a scanner that runs
them sees nothing. Application code has no reason to refuse to run under a debugger or in a VM, so
the check-then-exit shape is a strong signal of hidden behaviour.

## The threat

Supply-chain malware (typosquatted PyPI packages, a compromised maintainer's release, a pasted
snippet) runs in `setup.py`, at import time, or from a function the app calls. Dynamic analysis
and sandboxes are how registries and security teams catch it, so the payload first checks
`sys.gettrace()`, `IsDebuggerPresent()`, or the hostname, CPU model or DMI product name for
"VMware", "VirtualBox", "QEMU" or a sandbox vendor, and exits cleanly when it finds one (CWE-506,
Embedded Malicious Code).

## Why this guard fits the stack

The Python backends this project targets pull in many small packages and agent tools, and the
`obfuscated-payload-execution` guard already reads the decode-then-execute half of the same
malware playbook. This guard reads the anti-analysis half.

## Detection design

Mined from SleepingFolktales/package-scanner's anti-analysis checks, narrowed to the shape with
near-zero legitimate use.

1. **`applies()` gate:** `"python" in profile.features`. Product `.py` files under
   `python_scan_dirs`; test and non-product paths are skipped. Parsed with `safe_ast_parse`;
   unparseable files are skipped.
2. **Fires** HIGH once per `if` statement whose TEST holds an analysis indicator and whose BODY
   ends the process:
   - **Indicators:** a debugger check (`sys.gettrace()`, `IsDebuggerPresent()`,
     `CheckRemoteDebuggerPresent(...)`), or a string or bytes constant naming a VM, hypervisor or
     analysis sandbox (`vbox`, `virtualbox`, `vmware`, `qemu`, `xen`, `kvm`, `parallels`,
     `hyper-v`, `cuckoo`, `any.run`, `joebox`, `sbiedll`; whole word, case-insensitive) that the
     test COMPARES something against: a `Compare` operand, an argument of `startswith`/`endswith`/
     `find`/`index`/`count`, or an element of a literal a comprehension iterates while comparing.
     Where the compared value came from (`platform.node()`, `wmic`, `/sys/class/dmi/id/...`) does
     not matter. One hop through a name counts: `dbg = sys.gettrace()` then `if dbg:`, judged by
     the name's last assignment before the `if` in the same function, class body or module
     (an index per scope, so a module of thousands of assignments and `if`s stays linear). A class
     body with no earlier binding of the name reads it from the scope around the class, as Python
     does.
   - **The branch taken when the environment is present:** the body of the test, or the `else`
     of a negated one (`if not sys.gettrace(): run() else: sys.exit()`, `if 'vbox' not in node:
     ... else: ...`, `X is None`, `X == False`). The body is read for a negated test too, so
     `if not sys.gettrace(): sys.exit(0)` (exit when NO debugger is attached) also fires: an exit
     keyed on the analysis check either way is worth a look.
   - **Exits**, anywhere in that branch outside nested functions and classes: `sys.exit(...)`,
     `exit(...)`, `quit(...)`, `os._exit(...)`, `os.abort()`, `raise SystemExit`,
     `os.kill(os.getpid(), ...)`.
3. **Pragma:** `# security: allow-sandbox-evasion-exit` on the `if` line or the line above. Lines
   are numbered as `splitlines()` numbers them, and each Python line counts with every
   `splitlines()` line it spans, so a form feed or another line-ending separator above (in code or
   in a string), leading the `if` line, ending the pragma line, or between the test and the comment
   does not move the pragma off its line.
4. **Severity/standards:** `high`, `["OWASP:A08", "CWE-506"]`. Rule id
   `sandbox-evasion-exit/analysis-check-then-exit`. Maps to `8-sandbox-evasion-exit`.

## When NOT to flag

- A debugger check that changes behaviour without exiting (`if sys.gettrace(): TIMEOUT = None`,
  common in test tooling).
- Infrastructure code that branches on virtualisation without exiting.
- A prerequisite check (`if not shutil.which("VBoxManage"): sys.exit(...)`): the VM name is a
  lookup argument, not a comparison.
- A payment provider's sandbox mode (`if mode == "sandbox": raise SystemExit(...)`): a bare
  `sandbox` is not an indicator.
- A distribution name that merely contains a vendor (`xenial`).
- The `else` of a plain test (`if sys.gettrace(): verbose() else: sys.exit()`): it runs when no
  debugger is attached, which is not evasion.

**Known false positive, kept on purpose:** an installer or build script that refuses an
unsupported platform (`if 'qemu' in platform.machine(): sys.exit('unsupported platform')`,
`if engine == "kvm": sys.exit("kvm engine not enabled")`) has the same shape as evasion. It still
fires HIGH; read the exit's message, and suppress a reviewed one with the pragma.

## Tests

| Test | What it checks |
|---|---|
| `test_an_analysis_check_that_exits_fires` | `gettrace` + `sys.exit`/`os._exit`, `IsDebuggerPresent` + `raise SystemExit`, a hostname `in` check + `quit()`, bytes from `wmic` with `in`/`startswith`, an `any(...)` over sandbox names, a DMI product name `==` + `os.kill(getpid)`, inside a function |
| `test_finding_is_at_the_if_line` | the finding anchors on the `if` |
| `test_ordinary_code_is_silent` | FP-bait: a timeout change (with an unrelated exit in the file, so the exit rule itself is what keeps it silent), infra branching, a prerequisite lookup, a payment sandbox, an exit in a nested function, `xenial`, a debugger call named only in a string (both narrowings mutation-proven) |
| `test_tests_are_not_scanned` | a test file is not read |
| `test_pragma_on_the_if_line_or_above` / `test_pragma_in_a_string_does_not_silence` | the pragma as a comment only |
| `test_unparseable_source_is_skipped` / `test_applies_only_with_python` | total on bad source; the gate |
| `test_an_indicator_through_a_variable_or_an_else_exit_fires` | one hop through a name (module, function and class scope; a class body reading the module's or its function's binding; a function's own binding over the module's), the `else` exit of `not X` and `not in` |
| `test_a_variable_or_else_that_is_not_the_evasion_shape_is_silent` | FP-bait: the `else` of a plain test, a name rebound before the `if`, a binding after the `if`, a name bound in another function, a function binding that hides a module indicator, a class binding that hides one |
| `test_a_separator_on_the_if_or_pragma_line_keeps_the_pragma` | a form feed leading the `if` line, ending the pragma line, and between the test and the comment; the same file without the pragma fires |
| `test_a_pragma_outside_the_if_line_and_the_one_above_does_not_count` | a pragma two lines up, after the body, or on a sibling below (also across a form feed) leaves the `if` firing |
| `test_the_variable_lookup_stays_linear_on_many_assignments` | linear growth on 1000 to 8000 assignments and `if`s in one module (was quadratic) |
| `test_a_line_ending_separator_above_keeps_the_pragma_on_its_line` | form feed (line end and own line), `\x0b`, `\x1c`, U+2028 and `\r` in a string, pragma on the line and above; the same file without it fires (mutation: the old mapping fails 5 of these) |

## Known bypasses

- Shapes other than an `if` statement: a ternary (`sys.exit() if sys.gettrace() else run()`),
  `while sys.gettrace(): sys.exit()`, `assert not sys.gettrace()`.
- An early `return` from `main()` instead of an exit, and import aliases (`import sys as s`,
  `from os import _exit`).
- Indicators the list does not hold: `/proc/self/status` `TracerPid`, `'pdb' in sys.modules`,
  timing skew.
- One-hop shapes the name lookup does not read: a tuple unpack (`a, dbg = 1, sys.gettrace()`), a
  walrus (`if (dbg := sys.gettrace()):`), and a module-level variable read inside a function.

- A check in one function and the exit in another (`if is_vm(): bail()`), or a check that
  returns instead of exiting, so the payload is simply skipped.
- VM names held in a module-level list compared through a helper, or built at run time.
- Non-Python payloads (a `postinstall` script, a native extension).

## What this guard does NOT prove

- That code without the check is benign, or that a flagged check guards a payload: it reports
  the anti-analysis shape, which a human confirms by reading what runs when the check passes.

# Examples

```python
# Fires: sandbox-evasion-exit/analysis-check-then-exit
import sys, platform
if sys.gettrace() or "vbox" in platform.node().lower():
    sys.exit(0)
run_payload()

# Silent: test tooling that relaxes a timeout under a debugger
if sys.gettrace() is not None:
    TIMEOUT = None
```

# Citations

- SleepingFolktales/package-scanner (anti-analysis heuristics): https://github.com/SleepingFolktales/package-scanner
- CWE-506, Embedded Malicious Code: https://cwe.mitre.org/data/definitions/506.html
- OWASP Top 10 2021 A08, Software and Data Integrity Failures: https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/
