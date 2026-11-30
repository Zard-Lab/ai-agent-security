"""Tests for AnsibleRiskyOctalModeGuard — planted-violation + FP-bait."""
from __future__ import annotations

import pytest

from agentsec.guards.ansible_risky_octal_mode import AnsibleRiskyOctalModeGuard
from tests.guards._common import *  # noqa: F401,F403

_RULE = "ansible-risky-octal-mode/unquoted-decimal-mode"


def _run(tmp_path: Path, task: str) -> list:
    (tmp_path / "site.yml").write_text("- hosts: all\n  tasks:\n" + task, encoding="utf-8")
    return AnsibleRiskyOctalModeGuard().run(tmp_path, mkprofile(tmp_path, features={"ansible"}))


def _task(module: str, mode_line: str) -> str:
    return f"    - name: t\n      {module}:\n        dest: /etc/ssl/key.pem\n        {mode_line}\n"


@pytest.mark.parametrize("value", ["600", "644", "755", "640", "1777", "700"])
def test_unquoted_decimal_looking_mode_fires(tmp_path: Path, value: str) -> None:
    findings = _run(tmp_path, _task("ansible.builtin.copy", f"mode: {value}"))
    hit = next(f for f in findings if f.rule == _RULE)
    assert hit.severity == "medium"
    assert hit.location.endswith("site.yml:6")


@pytest.mark.parametrize(
    "module",
    [
        "file", "copy", "template", "lineinfile", "replace", "assemble", "unarchive", "synchronize",
        "ini_file", "community.general.ini_file", "ansible.posix.synchronize", "ansible.builtin.file",
    ],
)
def test_all_listed_modules_fire(tmp_path: Path, module: str) -> None:
    assert any(f.rule == _RULE for f in _run(tmp_path, _task(module, "mode: 644")))


def test_mode_under_args_fires(tmp_path: Path) -> None:
    task = "    - name: t\n      ansible.builtin.file:\n        dest: /x\n      args:\n        mode: 755\n"
    assert any(f.rule == _RULE for f in _run(tmp_path, task))


@pytest.mark.parametrize(
    "mode_line",
    [
        'mode: "0600"',
        "mode: '0644'",
        "mode: 0600",
        "mode: 0o600",
        "mode: u=rw,g=,o=",
        "mode: preserve",
        "mode: u+rwx,g-w",
        'mode: "{{ file_mode }}"',
        "mode: 0755  # already octal",
        "mode: 900",
        "mode: 64",
        "mode: '600'",
    ],
)
def test_correct_or_irrelevant_modes_are_safe(tmp_path: Path, mode_line: str) -> None:
    assert _run(tmp_path, _task("ansible.builtin.copy", mode_line)) == []


def test_other_modules_are_out_of_scope(tmp_path: Path) -> None:
    assert _run(tmp_path, _task("ansible.builtin.get_url", "mode: 644")) == []


def test_mode_in_loop_data_or_vars_is_safe(tmp_path: Path) -> None:
    task = (
        "    - name: t\n      ansible.builtin.debug:\n        msg: x\n"
        "      vars:\n        mode: 644\n"
        "    - name: u\n      ansible.builtin.file:\n        dest: \"{{ item.p }}\"\n        mode: \"0644\"\n"
        "      loop:\n        - p: /a\n          mode: 644\n"
    )
    assert _run(tmp_path, task) == []


def test_commented_mode_is_safe(tmp_path: Path) -> None:
    assert _run(tmp_path, "    - name: t\n      ansible.builtin.copy:\n        dest: /x\n        # mode: 600\n") == []


def test_second_task_after_safe_first_is_reported_on_its_own_line(tmp_path: Path) -> None:
    task = (
        "    - name: ok\n      ansible.builtin.file:\n        dest: /a\n        mode: \"0600\"\n"
        "    - name: bad\n      ansible.builtin.file:\n        dest: /b\n        mode: 600\n"
    )
    findings = _run(tmp_path, task)
    assert len(findings) == 1
    assert findings[0].location.endswith("site.yml:10")


def test_pragma_suppresses(tmp_path: Path) -> None:
    (tmp_path / "site.yml").write_text(
        "# security: allow-ansible-risky-octal-mode\n- hosts: all\n  tasks:\n"
        + _task("ansible.builtin.copy", "mode: 600"),
        encoding="utf-8",
    )
    assert AnsibleRiskyOctalModeGuard().run(tmp_path, mkprofile(tmp_path, features={"ansible"})) == []


def test_nonproduct_path_skipped(tmp_path: Path) -> None:
    d = tmp_path / "examples"
    d.mkdir()
    (d / "demo.yml").write_text(
        "- hosts: all\n  tasks:\n" + _task("ansible.builtin.copy", "mode: 600"), encoding="utf-8",
    )
    assert AnsibleRiskyOctalModeGuard().run(tmp_path, mkprofile(tmp_path, features={"ansible"})) == []


def test_not_applies_without_ansible_feature(tmp_path: Path) -> None:
    assert not AnsibleRiskyOctalModeGuard().applies(mkprofile(tmp_path, features=set()))
