from __future__ import annotations

from agentsec.guards.ansible_no_log_disabled_on_secret_task import AnsibleNoLogDisabledOnSecretTaskGuard
from tests.guards._common import *  # noqa: F401,F403


def test_flags_no_log_false_before_jinja_secret_var(tmp_path: Path) -> None:
    (tmp_path / "site.yml").write_text(
        "- hosts: all\n"
        "  tasks:\n"
        "    - name: fetch db credentials\n"
        "      no_log: false\n"
        "      uri:\n"
        "        url: https://vault.internal/v1/db\n"
        "        headers:\n"
        "          Authorization: \"Bearer {{ vault_db_token }}\"\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"ansible"})
    findings = AnsibleNoLogDisabledOnSecretTaskGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "ansible-no-log-disabled-on-secret-task/no-log-false-near-secret"
    assert findings[0].severity == "high"


def test_flags_no_log_false_after_literal_secret_arg_key(tmp_path: Path) -> None:
    (tmp_path / "site.yml").write_text(
        "- hosts: all\n"
        "  tasks:\n"
        "    - name: create db user\n"
        "      mysql_user:\n"
        "        password: \"{{ new_password }}\"\n"
        "      no_log: no\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"ansible"})
    findings = AnsibleNoLogDisabledOnSecretTaskGuard().run(tmp_path, profile)
    assert len(findings) == 1


def test_silent_when_no_log_true(tmp_path: Path) -> None:
    (tmp_path / "site.yml").write_text(
        "- hosts: all\n"
        "  tasks:\n"
        "    - name: fetch db credentials\n"
        "      no_log: true\n"
        "      uri:\n"
        "        headers:\n"
        "          Authorization: \"Bearer {{ vault_db_token }}\"\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"ansible"})
    assert AnsibleNoLogDisabledOnSecretTaskGuard().run(tmp_path, profile) == []


def test_silent_when_no_log_false_but_no_secret_nearby(tmp_path: Path) -> None:
    (tmp_path / "site.yml").write_text(
        "- hosts: all\n"
        "  tasks:\n"
        "    - name: print current time\n"
        "      no_log: false\n"
        "      debug:\n"
        "        msg: \"{{ ansible_date_time.iso8601 }}\"\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"ansible"})
    assert AnsibleNoLogDisabledOnSecretTaskGuard().run(tmp_path, profile) == []


def test_silent_on_comment_mentioning_pattern(tmp_path: Path) -> None:
    # A doc comment merely mentioning the anti-pattern must NOT fire (FP-bait) — no real task.
    (tmp_path / "site.yml").write_text(
        "# Avoid this anti-pattern: no_log: false near password: fields\n"
        "- hosts: all\n"
        "  tasks:\n"
        "    - name: safe task\n"
        "      debug:\n"
        "        msg: hello\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"ansible"})
    assert AnsibleNoLogDisabledOnSecretTaskGuard().run(tmp_path, profile) == []


def test_pragma_suppresses(tmp_path: Path) -> None:
    (tmp_path / "site.yml").write_text(
        "# security: allow-ansible-no-log-disabled-on-secret-task\n"
        "- hosts: all\n"
        "  tasks:\n"
        "    - name: fetch db credentials\n"
        "      no_log: false\n"
        "      uri:\n"
        "        headers:\n"
        "          Authorization: \"Bearer {{ vault_db_token }}\"\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"ansible"})
    assert AnsibleNoLogDisabledOnSecretTaskGuard().run(tmp_path, profile) == []


def test_not_applies_without_ansible_feature(tmp_path: Path) -> None:
    (tmp_path / "site.yml").write_text(
        "- hosts: all\n  tasks:\n    - name: x\n      no_log: false\n      uri:\n        headers:\n          Authorization: \"Bearer {{ vault_db_token }}\"\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features=set())
    assert not AnsibleNoLogDisabledOnSecretTaskGuard().applies(profile)


def test_nonproduct_path_skipped(tmp_path: Path) -> None:
    d = tmp_path / "examples"
    d.mkdir(parents=True)
    (d / "demo.yml").write_text(
        "- hosts: all\n  tasks:\n    - name: x\n      no_log: false\n      uri:\n        headers:\n          Authorization: \"Bearer {{ vault_db_token }}\"\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"ansible"})
    assert AnsibleNoLogDisabledOnSecretTaskGuard().run(tmp_path, profile) == []


def test_silent_when_no_log_false_belongs_to_a_different_task(tmp_path: Path) -> None:
    # `no_log: false` is a benign toggle on one (non-secret) task; a DIFFERENT later task handles a
    # password. The proximity window must not cross the `- name:` boundary and misattribute the
    # override to the secret task (regression: #408 Major #3).
    (tmp_path / "site.yml").write_text(
        "- hosts: all\n"
        "  tasks:\n"
        "    - name: print a friendly banner\n"
        "      no_log: false\n"
        "      ansible.builtin.debug:\n"
        "        msg: starting run\n"
        "    - name: create app user\n"
        "      ansible.builtin.user:\n"
        "        name: app\n"
        "        password: \"{{ vault_app_password }}\"\n",
        encoding="utf-8",
    )
    from agentsec.guards.ansible_no_log_disabled_on_secret_task import (
        AnsibleNoLogDisabledOnSecretTaskGuard,
    )
    assert AnsibleNoLogDisabledOnSecretTaskGuard().run(tmp_path, mkprofile(tmp_path, features={"ansible"})) == []


def test_silent_across_nameless_tasks(tmp_path: Path) -> None:
    # The task-boundary temper must recognize NAMELESS tasks (`- <module>:`, no name:), not just
    # `- name:` -- otherwise the cross-task FP persists between nameless tasks (#408 fix-round High).
    (tmp_path / "site.yml").write_text(
        "- hosts: all\n"
        "  tasks:\n"
        "    - debug:\n"
        "        msg: hello\n"
        "      no_log: false\n"
        "    - ansible.builtin.user:\n"
        "        name: app\n"
        "        password: \"{{ vault_app_password }}\"\n",
        encoding="utf-8",
    )
    from agentsec.guards.ansible_no_log_disabled_on_secret_task import (
        AnsibleNoLogDisabledOnSecretTaskGuard,
    )
    assert AnsibleNoLogDisabledOnSecretTaskGuard().run(tmp_path, mkprofile(tmp_path, features={"ansible"})) == []



# -- no-log-absent-on-password-loop -------------------------------------------------------------

_LOOP_RULE = "ansible-no-log-disabled-on-secret-task/no-log-absent-on-password-loop"


def _run_loop(tmp_path: Path, tasks: str) -> list:
    (tmp_path / "site.yml").write_text("- hosts: all\n  tasks:\n" + tasks, encoding="utf-8")
    return AnsibleNoLogDisabledOnSecretTaskGuard().run(tmp_path, mkprofile(tmp_path, features={"ansible"}))


def test_password_param_in_loop_without_no_log_fires(tmp_path: Path) -> None:
    findings = _run_loop(
        tmp_path,
        "    - name: create users\n"
        "      ansible.builtin.user:\n"
        "        name: \"{{ item.name }}\"\n"
        "        password: \"{{ item.password }}\"\n"
        "      loop: \"{{ users }}\"\n",
    )
    hit = next(f for f in findings if f.rule == _LOOP_RULE)
    assert hit.severity == "medium"
    assert hit.location.endswith("site.yml:3")


def test_with_items_and_explicit_no_log_false_is_reported_once(tmp_path: Path) -> None:
    findings = _run_loop(
        tmp_path,
        "    - name: db users\n"
        "      mysql_user:\n"
        "        login_password: \"{{ item }}\"\n"
        "      with_items: \"{{ pw_list }}\"\n"
        "      no_log: false\n",
    )
    rules = [f.rule for f in findings]
    assert _LOOP_RULE not in rules  # the explicit-false rule already owns this shape
    assert any(r.endswith("no-log-false-near-secret") for r in rules)


def test_no_log_off_without_a_secret_signal_still_fires_loop_rule(tmp_path: Path) -> None:
    findings = _run_loop(
        tmp_path,
        "    - name: db users\n"
        "      community.mysql.mysql_user:\n"
        "        name: x\n"
        "        passwd: foo\n"
        "      loop: [a, b]\n"
        "      no_log: no\n",
    )
    assert any(f.rule == _LOOP_RULE for f in findings)


def test_inline_k_v_password_in_loop_fires(tmp_path: Path) -> None:
    findings = _run_loop(
        tmp_path,
        "    - name: legacy\n"
        "      command: mysql_setpw user={{ item }} password={{ pw }}\n"
        "      with_items: [a]\n",
    )
    assert any(f.rule == _LOOP_RULE for f in findings)


def test_args_block_password_in_loop_fires(tmp_path: Path) -> None:
    findings = _run_loop(
        tmp_path,
        "    - name: via args\n"
        "      my_module:\n"
        "        x: 1\n"
        "      args:\n"
        "        db_password: \"{{ item }}\"\n"
        "      loop: [a]\n",
    )
    assert any(f.rule == _LOOP_RULE for f in findings)


def test_loop_with_no_log_true_is_safe(tmp_path: Path) -> None:
    findings = _run_loop(
        tmp_path,
        "    - name: create users\n"
        "      ansible.builtin.user:\n"
        "        password: \"{{ item.password }}\"\n"
        "      loop: \"{{ users }}\"\n"
        "      no_log: true\n",
    )
    assert findings == []


def test_loop_with_jinja_no_log_is_safe(tmp_path: Path) -> None:
    findings = _run_loop(
        tmp_path,
        "    - name: create users\n"
        "      ansible.builtin.user:\n"
        "        password: \"{{ item.password }}\"\n"
        "      loop: \"{{ users }}\"\n"
        "      no_log: \"{{ hide_secrets }}\"\n",
    )
    assert findings == []


def test_password_task_without_loop_is_safe(tmp_path: Path) -> None:
    findings = _run_loop(
        tmp_path,
        "    - name: create user\n"
        "      ansible.builtin.user:\n"
        "        name: app\n"
        "        password: \"{{ vault_app_password }}\"\n",
    )
    assert findings == []


def test_loop_without_password_param_is_safe(tmp_path: Path) -> None:
    findings = _run_loop(
        tmp_path,
        "    - name: install packages\n"
        "      ansible.builtin.package:\n"
        "        name: \"{{ item }}\"\n"
        "      loop: [git, curl]\n",
    )
    assert findings == []


def test_password_lock_and_update_password_are_not_secrets(tmp_path: Path) -> None:
    findings = _run_loop(
        tmp_path,
        "    - name: lock users\n"
        "      ansible.builtin.user:\n"
        "        name: \"{{ item }}\"\n"
        "        password_lock: true\n"
        "        update_password: on_create\n"
        "        password_expire_max: 90\n"
        "      loop: [a, b]\n",
    )
    assert findings == []


def test_password_in_set_fact_or_task_vars_with_loop_is_safe(tmp_path: Path) -> None:
    findings = _run_loop(
        tmp_path,
        "    - name: build facts\n"
        "      ansible.builtin.set_fact:\n"
        "        db_password: \"{{ item }}\"\n"
        "      loop: [a]\n"
        "    - name: with vars\n"
        "      ansible.builtin.debug:\n"
        "        msg: hi\n"
        "      vars:\n"
        "        admin_password: x\n"
        "      loop: [a]\n",
    )
    assert findings == []


def test_password_in_loop_data_is_not_a_module_param(tmp_path: Path) -> None:
    findings = _run_loop(
        tmp_path,
        "    - name: show accounts\n"
        "      ansible.builtin.debug:\n"
        "        var: item.name\n"
        "      loop:\n"
        "        - name: a\n"
        "          password: x\n",
    )
    assert findings == []


def test_password_loop_pragma_suppresses(tmp_path: Path) -> None:
    (tmp_path / "site.yml").write_text(
        "# security: allow-ansible-no-log-disabled-on-secret-task\n"
        "- hosts: all\n  tasks:\n"
        "    - name: create users\n"
        "      ansible.builtin.user:\n"
        "        password: \"{{ item.password }}\"\n"
        "      loop: \"{{ users }}\"\n",
        encoding="utf-8",
    )
    assert AnsibleNoLogDisabledOnSecretTaskGuard().run(tmp_path, mkprofile(tmp_path, features={"ansible"})) == []


_LOOP_TASK = (
    "      - name: create users\n"
    "        ansible.builtin.user:\n"
    "          password: \"{{ item.password }}\"\n"
    "        loop: \"{{ users }}\"\n"
)


def test_block_level_no_log_true_covers_a_looping_task(tmp_path: Path) -> None:
    findings = _run_loop(tmp_path, "    - block:\n" + _LOOP_TASK + "      no_log: true\n")
    assert [f.rule for f in findings if f.rule == _LOOP_RULE] == []


def test_play_level_no_log_true_covers_a_looping_task(tmp_path: Path) -> None:
    (tmp_path / "site.yml").write_text(
        "- hosts: all\n  no_log: true\n  tasks:\n" + _LOOP_TASK.replace("      - ", "    - ", 1)
        .replace("\n        ", "\n      "),
        encoding="utf-8",
    )
    findings = AnsibleNoLogDisabledOnSecretTaskGuard().run(tmp_path, mkprofile(tmp_path, features={"ansible"}))
    assert [f.rule for f in findings if f.rule == _LOOP_RULE] == []


def test_block_without_no_log_and_a_sibling_outside_the_block_still_fire(tmp_path: Path) -> None:
    findings = _run_loop(
        tmp_path,
        "    - block:\n" + _LOOP_TASK + "      no_log: true\n"
        "    - name: unprotected\n"
        "      ansible.builtin.user:\n"
        "        password: \"{{ item.password }}\"\n"
        "      loop: \"{{ users }}\"\n",
    )
    hits = [f for f in findings if f.rule == _LOOP_RULE]
    assert len(hits) == 1 and hits[0].location.endswith("site.yml:9")
    findings = _run_loop(tmp_path, "    - block:\n" + _LOOP_TASK + "      no_log: false\n")
    assert [f.rule for f in findings if f.rule == _LOOP_RULE] != []
