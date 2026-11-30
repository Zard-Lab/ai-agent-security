"""Guard: Ansible task explicitly disables no_log while handling a secret (checklist §10).

Ansible's `no_log: true` suppresses a task's arguments/results from every log line,
callback plugin, and CI artifact. Explicitly setting `no_log: false` (or `no`) near a
secret-shaped value is strictly worse than never setting `no_log` at all: the author
made an active decision to defeat the suppression, dumping the resolved secret into
plaintext logs (the 2024 TeamCity-Ansible-plugin incident: build logs contained every
customer's SSH private key after exactly this override).

Sourced from njsscan-scanner's sibling project `ansible-security-scanner`'s
`ansible_hygiene.yml` rule pack (rules `no_log_explicitly_false_on_credential_task` and
`no_log_false_on_secret_handling_task`, verified against real fetched source), combined
into one guard/rule slug — both check the same underlying anti-pattern (`no_log: false`
near a secret signal), just via two different secret-signal shapes: a Jinja variable
reference (`{{ vault_db_password }}`) or a literal module-arg key (`password:`).

Fires HIGH when `no_log: false`/`no_log: no` appears within ~400 characters of either
shape, in either order (the secret signal may appear before or after the `no_log` key).
CWE-200/CWE-532/CWE-778, OWASP:A09.

    - name: fetch db credentials
      no_log: false
      uri:
        url: "https://vault.internal/v1/db"
        headers:
          Authorization: "Bearer {{ vault_db_token }}"  # security: allow-ansible-no-log-disabled-on-secret-task

A second rule, `no-log-absent-on-password-loop` (MEDIUM), mined from ansible-lint's
`no-log-password`: a task whose module has a password-ish parameter AND loops (`loop:`/`with_*:`)
without `no_log: true` prints every `item` in the loop result, leaking each secret even at
default verbosity. A `no_log` value that is a Jinja expression is trusted and stays silent;
`no_log: false` already reported by the first rule is not reported twice.

Suppress an audited, intentional case with the pragma above anywhere in the file.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    is_nonproduct_path,
    iter_files,
    pragma_present,
    read,
    rel,
    strip_hash_comments,
)

_SUFFIXES = (".yml", ".yaml")
_PRAGMA = "security: allow-ansible-no-log-disabled-on-secret-task"

_NO_LOG_FALSE = r"no_log\s*:\s*(?:false|no|False|No)\b"
_SECRET_SIGNAL = (
    r"(?:\{\{\s*(?:vault_[A-Za-z0-9_]+|[A-Za-z0-9_]+"  # nosec B105 (detection pattern, not a credential)
    r"(?:_password|_passwd|_token|_secret|_api_key|_apikey|_private_key))\s*\}\}"
    r"|(?:password|token|secret|api_key|authorization|bearer|access_key|private_key)\s*:)"
)
# The proximity window must stay INSIDE one task: it may not cross a task boundary, or an unrelated
# `no_log: false` on a DIFFERENT task would be misattributed to this secret-handling task purely by
# char distance. A task boundary is a new sequence-item mapping (`\n- <key>:`) — matched by name OR
# module key (`- name:`, `- command:`, `- ansible.builtin.copy:`), so NAMELESS tasks are scoped too
# (a bare `- name:`-only temper missed them). A `- scalar` loop value has no `:` and is not a boundary.
_SAME_TASK = r"(?:(?!\n\s*-\s+[\w.]+\s*:)[\s\S])"
_PATTERN = re.compile(
    rf"{_NO_LOG_FALSE}{_SAME_TASK}{{0,400}}?{_SECRET_SIGNAL}"
    rf"|{_SECRET_SIGNAL}{_SAME_TASK}{{0,400}}?{_NO_LOG_FALSE}"
)


@dataclass
class AnsibleTask:
    """One YAML task mapping, found by indentation (no YAML parse: the guards here are textual)."""

    line: int  # 1-based line of the `- key:` that opens the task
    text: str  # the task's own lines, joined
    # direct key -> (inline value after the colon, lines indented under the key)
    keys: dict[str, tuple[str, list[str]]] = field(default_factory=dict)
    # `no_log` value set by the innermost enclosing play/`block:` that sets one (Ansible inherits it
    # down to every task), else None. The task's own `no_log` stays in `keys`.
    inherited_no_log: str | None = None


_ITEM_START = re.compile(r"^(?P<dash>\s*)-\s+(?P<key>[A-Za-z_][\w.]*)\s*:(?P<rest>.*)$")
_DIRECT_KEY = re.compile(r"^(?P<key>[A-Za-z_][\w.]*)\s*:(?P<rest>.*)$")
_STRUCTURAL_KEYS = frozenset({
    "hosts", "tasks", "pre_tasks", "post_tasks", "handlers", "roles", "block", "rescue", "always",
})
_TASK_KEYWORDS = frozenset({
    "name", "when", "loop", "loop_control", "register", "vars", "tags", "become", "become_user",
    "become_method", "delegate_to", "delegate_facts", "no_log", "ignore_errors", "ignore_unreachable",
    "changed_when", "failed_when", "notify", "environment", "until", "retries", "delay", "run_once",
    "check_mode", "diff", "connection", "any_errors_fatal", "listen", "async", "poll", "throttle",
    "module_defaults", "collections", "remote_user", "debugger", "args", "action", "local_action",
})


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def iter_ansible_tasks(code: str) -> Iterator[AnsibleTask]:
    """Yield each task mapping in comment-stripped YAML `code`. Plays and `block:` containers are
    skipped (their children are yielded on their own), so a key found in a task's own sections
    can never belong to a nested task. A container's `no_log` is carried to its children as
    `inherited_no_log`, because Ansible applies it to every nested task."""
    lines = code.split("\n")
    tasks: list[tuple[int, int, AnsibleTask]] = []  # (first line index, last line index, task)
    containers: list[tuple[int, int, str]] = []  # (first, last, no_log value) for no_log containers
    for i, raw in enumerate(lines):
        m = _ITEM_START.match(raw)
        if not m:
            continue
        dash = len(m.group("dash"))
        key_indent = m.start("key")
        body = [raw]
        for nxt in lines[i + 1:]:
            if nxt.strip() and _indent(nxt) <= dash:
                break
            body.append(nxt)
        task = AnsibleTask(line=i + 1, text="\n".join(body))
        cur = m.group("key")
        task.keys[cur] = (m.group("rest").strip(), [])
        for ln in body[1:]:
            if not ln.strip():
                continue
            if _indent(ln) == key_indent and not ln.lstrip().startswith("-"):
                dm = _DIRECT_KEY.match(ln.strip())
                if dm:
                    cur = dm.group("key")
                    task.keys[cur] = (dm.group("rest").strip(), [])
                    continue
            if _indent(ln) >= key_indent:
                task.keys[cur][1].append(ln)
        if any(k in _STRUCTURAL_KEYS for k in task.keys):
            if "no_log" in task.keys:
                containers.append((i, i + len(body) - 1, task.keys["no_log"][0]))
            continue
        tasks.append((i, i + len(body) - 1, task))
    for start, _end, task in tasks:
        enclosing = [c for c in containers if c[0] < start <= c[1]]
        if enclosing:
            task.inherited_no_log = max(enclosing, key=lambda c: c[0])[2]
        yield task


def task_module(task: AnsibleTask) -> str | None:
    """The module key of a task: the first direct key that is not a task keyword."""
    for k in task.keys:
        if k not in _TASK_KEYWORDS and not k.startswith("with_"):
            return k
    return None


_NO_LOG_OFF = re.compile(r"(?:false|no|off)", re.IGNORECASE)
_PWD_KEY = re.compile(r"^\s*-?\s*([A-Za-z_]*(?:password|passwd)[A-Za-z_]*)\s*:", re.IGNORECASE)
_PWD_INLINE = re.compile(r"\b([A-Za-z_]*(?:password|passwd)[A-Za-z_]*)=", re.IGNORECASE)
_PWD_NOT_SECRET = re.compile(
    r"lock|expire|expiry|file|path|length|prompt|min|max|age|policy|update_password|mismatch|remove",
    re.IGNORECASE,
)
# Modules whose arguments are data, not credentials handed to a service.
_DATA_MODULES = frozenset({
    "set_fact", "debug", "assert", "fail", "include_vars", "meta", "pause", "add_host", "group_by",
    "include_tasks", "import_tasks", "include_role", "import_role", "include", "import_playbook",
})


def _password_param(task: AnsibleTask) -> str | None:
    """A password-ish parameter name in the task's module arguments (or its `args:`)."""
    mod = task_module(task)
    if mod is None or mod.rsplit(".", 1)[-1] in _DATA_MODULES:
        return None
    for key in (mod, "args"):
        if key not in task.keys:
            continue
        inline, body = task.keys[key]
        for im in _PWD_INLINE.finditer(inline):
            if not _PWD_NOT_SECRET.search(im.group(1)):
                return im.group(1)
        for ln in body:
            pm = _PWD_KEY.match(ln)
            if pm and not _PWD_NOT_SECRET.search(pm.group(1)):
                return pm.group(1)
    return None


class AnsibleNoLogDisabledOnSecretTaskGuard(Guard):
    id = "ansible-no-log-disabled-on-secret-task"
    title = "Ansible task explicitly disables no_log while handling a secret"
    area = "Logging"

    # site.yml: no_log: false near {{ vault_db_token }} -> fires ansible-no-log-disabled-on-secret-task.
    # Gated broadly on Ansible playbook-shape presence (the "hosts:"+"tasks:" content scan already
    # detects this file itself, so no separate marker is needed).
    canary_plant = CanaryPlant(
        files={
            "site.yml": (
                "- hosts: all\n"
                "  tasks:\n"
                "    - name: fetch db credentials\n"
                "      no_log: false\n"
                "      uri:\n"
                "        url: https://vault.internal/v1/db\n"
                "        headers:\n"
                '          Authorization: "Bearer {{ vault_db_token }}"\n'
            ),
            # site_password_loop.yml: a looping user task with a password and no no_log ->
            # fires ansible-no-log-disabled-on-secret-task/no-log-absent-on-password-loop.
            "site_password_loop.yml": (  # nosec B105 (a canary plant file name, not a credential)
                "- hosts: all\n"
                "  tasks:\n"
                "    - name: create users\n"
                "      ansible.builtin.user:\n"
                '        name: "{{ item.name }}"\n'
                '        password: "{{ item.password }}"\n'
                '      loop: "{{ users }}"\n'
            ),
        },
        expects=frozenset({
            "ansible-no-log-disabled-on-secret-task/no-log-false-near-secret",
            "ansible-no-log-disabled-on-secret-task/no-log-absent-on-password-loop",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "ansible" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, _SUFFIXES):
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            text = read(f)
            if pragma_present(_PRAGMA, text, dialect="yaml"):
                continue
            # Strip whole-line/trailing `#` comments before matching — a doc comment merely
            # mentioning "no_log: false" and "password:" must not fire (same false-positive
            # class this session's invisible-unicode and js-buffer-noassert fixes hit). Line
            # count is preserved, so a match position in the stripped text still maps to the
            # correct line number in the original file.
            code = strip_hash_comments(text)
            out.extend(self._password_loop_findings(rel(root, f), code))
            m = _PATTERN.search(code)
            if not m:
                continue
            line = code.count("\n", 0, m.start()) + 1
            out.append(
                Finding(
                    check_id=self.id,
                    severity="high",
                    title=self.title,
                    location=f"{rel(root, f)}:{line}",
                    message=(
                        "This task explicitly sets `no_log: false` near a secret-shaped value "
                        "(a vault/password/token Jinja variable or a password/token/secret/"
                        "api_key module argument). This defeats Ansible's log suppression and "
                        "dumps the resolved secret into every task-result log line, callback "
                        "plugin, and CI artifact."
                    ),
                    remediation=(
                        "Remove `no_log: false` (or change it to `no_log: true`). If you need "
                        "to confirm the task succeeded, register the result and debug only a "
                        "non-sensitive derived field (e.g. `{{ result.status }}`), never the "
                        "raw secret value."
                    ),
                    rule="ansible-no-log-disabled-on-secret-task/no-log-false-near-secret",
                    standards=["OWASP:A09", "CWE-200", "CWE-532"],
                )
            )
        return out

    def _password_loop_findings(self, r: str, code: str) -> list[Finding]:
        out: list[Finding] = []
        for task in iter_ansible_tasks(code):
            if not any(k == "loop" or k.startswith("with_") for k in task.keys):
                continue
            param = _password_param(task)
            if param is None:
                continue
            no_log = task.keys.get("no_log")
            if no_log is None and task.inherited_no_log is not None:
                inherited = task.inherited_no_log.strip().strip("'\"")
                if "{{" in inherited or "{%" in inherited or not _NO_LOG_OFF.fullmatch(inherited):
                    continue  # an enclosing play/block already sets `no_log: true` (or computes it)
            if no_log is not None:
                value = no_log[0].strip().strip("'\"")
                if "{{" in value or "{%" in value:
                    continue  # Jinja-valued: the author computes it, trust it
                if not _NO_LOG_OFF.fullmatch(value):
                    continue  # `true`/`yes`: suppressed
                if _PATTERN.search(task.text):
                    continue  # explicit false next to a secret: the first rule already reports it
            out.append(Finding(
                check_id=self.id,
                severity="medium",
                title=self.title,
                location=f"{r}:{task.line}",
                message=(
                    f"This looping task passes a `{param}` parameter and does not set "
                    "`no_log: true`. Ansible prints every loop `item` in the task result, so "
                    "each secret in the loop reaches the console and logs even without -v."
                ),
                remediation=(
                    "Add `no_log: true` to the task, and a `loop_control` `label` so progress "
                    "output stays readable without the secret."
                ),
                rule="ansible-no-log-disabled-on-secret-task/no-log-absent-on-password-loop",
                standards=["OWASP:A09", "CWE-532"],
            ))
        return out
