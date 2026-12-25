from __future__ import annotations

import pytest

from agentsec.guards.sandbox_evasion_exit import SandboxEvasionExitGuard
from tests._timing import assert_growth
from tests.guards._common import *  # noqa: F401,F403

_RULE = "sandbox-evasion-exit/analysis-check-then-exit"


def _run(tmp_path: Path, src: str, name: str = "pkg/core.py") -> list[Finding]:
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(src, encoding="utf-8")
    return SandboxEvasionExitGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}, python_dirs=["."]))


@pytest.mark.parametrize("src", [
    "import sys\nif sys.gettrace() is not None:\n    sys.exit(0)\n",
    "import sys, os\nif sys.gettrace():\n    os._exit(1)\n",
    "import ctypes, sys\nif ctypes.windll.kernel32.IsDebuggerPresent():\n    raise SystemExit\n",
    "import platform\nif 'vbox' in platform.node().lower():\n    quit()\n",
    "import subprocess, sys\nout = subprocess.check_output('wmic computersystem get model')\n"
    "if b'VMware' in out or out.startswith(b'QEMU'):\n    sys.exit()\n",
    "import socket, sys\nif any(v in socket.gethostname().lower() for v in ['cuckoo', 'joebox', 'any.run']):\n"
    "    sys.exit(0)\n",
    "import os, signal\nif open('/sys/class/dmi/id/product_name').read().strip() == 'VirtualBox':\n"
    "    os.kill(os.getpid(), signal.SIGKILL)\n",
    "import sys\ndef install():\n    if sys.gettrace():\n        print('bye')\n        sys.exit(0)\n",
])
def test_an_analysis_check_that_exits_fires(tmp_path: Path, src: str) -> None:
    out = _run(tmp_path, src)
    assert [f.rule for f in out] == [_RULE] and out[0].severity == "high"


def test_finding_is_at_the_if_line(tmp_path: Path) -> None:
    out = _run(tmp_path, "import sys\n\n\nif sys.gettrace():\n    sys.exit()\n")
    assert out[0].location.replace("\\", "/") == "pkg/core.py:4"


@pytest.mark.parametrize("src", [
    # FP-bait: a debugger check that only changes behaviour (test tooling), infra code that
    # branches on virtualisation without exiting, a prerequisite check, a payment sandbox mode,
    # an exit inside a nested function, and a debugger check named only in a string.
    "import sys\nif sys.gettrace() is not None:\n    TIMEOUT = None\nif args.version:\n    sys.exit(0)\n",
    "import platform, sys\nif 'kvm' in platform.release():\n    use_virtio = True\nelse:\n    pass\nsys.exit(main())\n",
    "import shutil, sys\nif not shutil.which('VBoxManage'):\n    sys.exit('install VirtualBox first')\n",
    "import sys\nif settings.PAYPAL_MODE == 'sandbox':\n    raise SystemExit('payouts are off in sandbox')\n",
    "import sys\nif sys.gettrace():\n    def stop():\n        sys.exit()\n    register(stop)\n",
    "import sys\nif 'xenial' in distro:\n    sys.exit('Ubuntu 16.04 is not supported')\n",
    "import sys\nHELP = 'exits when sys.gettrace() is set'\nif args.version:\n    sys.exit(0)\n",
])
def test_ordinary_code_is_silent(tmp_path: Path, src: str) -> None:
    assert _run(tmp_path, src) == []


def test_tests_are_not_scanned(tmp_path: Path) -> None:
    src = "import sys\nif sys.gettrace():\n    sys.exit()\n"
    assert _run(tmp_path, src, name="tests/test_debug.py") == []


def test_pragma_on_the_if_line_or_above(tmp_path: Path) -> None:
    same = "import sys\nif sys.gettrace():  # security: allow-sandbox-evasion-exit\n    sys.exit()\n"
    above = "import sys\n# security: allow-sandbox-evasion-exit (anti-cheat, reviewed)\nif sys.gettrace():\n    sys.exit()\n"
    assert _run(tmp_path, same, "a.py") == [] and _run(tmp_path, above, "b.py") == []


def test_pragma_in_a_string_does_not_silence(tmp_path: Path) -> None:
    src = "import sys\nN = '# security: allow-sandbox-evasion-exit'\nif sys.gettrace():\n    sys.exit()\n"
    assert [f.rule for f in _run(tmp_path, src)] == [_RULE]


def test_unparseable_source_is_skipped(tmp_path: Path) -> None:
    assert _run(tmp_path, "if sys.gettrace(:\n    sys.exit(\n") == []


def test_applies_only_with_python() -> None:
    assert SandboxEvasionExitGuard().applies(mkprofile(Path("."), features={"python"}))
    assert not SandboxEvasionExitGuard().applies(mkprofile(Path("."), features={"javascript"}))


# -- the indicator through a variable, and the exit in the else of a negated test ----------------

@pytest.mark.parametrize("src", [
    "import sys\ndbg = sys.gettrace()\nif dbg:\n    sys.exit(0)\n",
    "import sys, platform\nvm = 'vbox' in platform.node().lower()\nif vm:\n    sys.exit(0)\n",
    "import sys\ndef main():\n    dbg = sys.gettrace()\n    if dbg is not None:\n        sys.exit(0)\n",
    "import sys\nif not sys.gettrace():\n    run()\nelse:\n    sys.exit(0)\n",
    "import sys, platform\nif 'vbox' not in platform.node():\n    run()\nelse:\n    sys.exit(0)\n",
    # a class body is a scope of its own, and the function's own binding wins over the module's
    "import sys\nclass A:\n    dbg = sys.gettrace()\n    if dbg:\n        sys.exit(0)\n",
    "import sys\ndbg = load_config().debug\ndef main():\n    dbg = sys.gettrace()\n    if dbg:\n        sys.exit(0)\n",
    # a class body reads a name it has not bound yet from the scope around it
    "import sys\ndbg = sys.gettrace()\nclass A:\n    if dbg:\n        sys.exit()\n",
    "import sys\ndef main():\n    dbg = sys.gettrace()\n    class A:\n        if dbg:\n            sys.exit()\n",
])
def test_an_indicator_through_a_variable_or_an_else_exit_fires(tmp_path: Path, src: str) -> None:
    assert len(_run(tmp_path, src)) == 1


@pytest.mark.parametrize("src", [
    # FP-bait: the else of a plain test runs when NO debugger is attached (not evasion), a name
    # rebound to something unrelated before the `if`, and a name bound in another function.
    "import sys\nif sys.gettrace():\n    enable_debug_logging()\nelse:\n    sys.exit(0)\n",
    "import sys\ndbg = sys.gettrace()\ndbg = load_config().debug\nif dbg:\n    sys.exit(0)\n",
    "import sys\ndef probe():\n    dbg = sys.gettrace()\n    return dbg\ndef main(dbg):\n    if dbg:\n        sys.exit(0)\n",
    # the binding must come BEFORE the `if`, and a function's own binding hides the module's
    "import sys\ndbg = None\nif dbg:\n    sys.exit(0)\ndbg = sys.gettrace()\n",
    "import sys\ndbg = sys.gettrace()\ndef main():\n    dbg = load_config().debug\n    if dbg:\n        sys.exit(0)\n",
    # the class's own earlier binding hides the module's
    "import sys\ndbg = sys.gettrace()\nclass A:\n    dbg = load_config().debug\n    if dbg:\n        sys.exit()\n",
])
def test_a_variable_or_else_that_is_not_the_evasion_shape_is_silent(tmp_path: Path, src: str) -> None:
    assert _run(tmp_path, src) == []


# -- a separator ending a line above does not move the pragma (it used to void it) -------------

@pytest.mark.parametrize("prefix", [
    "X = 1\x0c\n",
    "\x0c\n",
    'DOC = """a\x0b\nb"""\n',
    'DOC = """a\x1c\nb"""\n',
    'DOC = """a \nb"""\n',
    'DOC = """a\r\nb"""\n',
])
@pytest.mark.parametrize("above", [False, True])
def test_a_line_ending_separator_above_keeps_the_pragma_on_its_line(tmp_path: Path, prefix: str, above: bool) -> None:
    pragma = "# security: allow-sandbox-evasion-exit"
    check = (f"{pragma}\nif sys.gettrace():\n" if above else f"if sys.gettrace():  {pragma}\n")
    src = f"{prefix}import sys\n{check}    sys.exit()\n"
    assert _run(tmp_path, src) == []
    assert len(_run(tmp_path, src.replace(pragma, "# a note"))) == 1


@pytest.mark.parametrize("src", [
    # a form feed leading the `if` line, ending the pragma line above, or between test and comment
    "import sys\n\x0cif sys.gettrace():  {pragma}\n    sys.exit()\n",
    "import sys\n{pragma}\x0c\nif sys.gettrace():\n    sys.exit()\n",
    "import sys\nif sys.gettrace():\x0c  {pragma}\n    sys.exit()\n",
])
def test_a_separator_on_the_if_or_pragma_line_keeps_the_pragma(tmp_path: Path, src: str) -> None:
    assert _run(tmp_path, src.format(pragma="# security: allow-sandbox-evasion-exit")) == []
    assert len(_run(tmp_path, src.format(pragma="# a note"))) == 1


def test_the_variable_lookup_stays_linear_on_many_assignments(tmp_path: Path) -> None:
    """Performance pin: each `if` used to rescan every assignment of its scope (about 64 s at 16000)."""

    def scan(n: int) -> None:
        body = "".join(f"v{i} = {i}\n" for i in range(n)) + "".join(f"if v{i} and w{i}:\n    pass\n" for i in range(n))
        assert _run(tmp_path / str(n), f"import sys\n{body}def f():\n    sys.exit()\n") == []

    assert_growth(scan, [1000, 2000, 4000, 8000], expected="linear")


@pytest.mark.parametrize("src", [
    # the pragma two lines up, after the body, or on a sibling below does not reach the `if`
    "import sys\n{pragma}\nx = 1\nif sys.gettrace():\n    sys.exit()\n",
    "import sys\nif sys.gettrace():\n    sys.exit()\nfoo()  {pragma}\n",
    "import sys\nif sys.gettrace():\n    sys.exit()\nx = 1\n{pragma}\n",
    # the same with a form feed in the lines between
    "import sys\n{pragma}\nx = 1\x0c\nif sys.gettrace():\n    sys.exit()\n",
    "import sys\nif sys.gettrace():\n    sys.exit()\x0c\nfoo()  {pragma}\n",
])
def test_a_pragma_outside_the_if_line_and_the_one_above_does_not_count(tmp_path: Path, src: str) -> None:
    assert len(_run(tmp_path, src.format(pragma="# security: allow-sandbox-evasion-exit"))) == 1
