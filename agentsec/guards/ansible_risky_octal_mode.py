"""Guard: an Ansible file task gives `mode` as an unquoted decimal-looking number (checklist §2b).

`mode: 644` is not `0644`. YAML reads the bare `644` as the decimal integer 644, which Ansible
then applies as octal 1204 (setuid-adjacent sticky bit, no owner execute, odd group bits): a key
file meant to be `600` ends up `1130`. Quoting (`"0600"`) or a leading zero (`0600`) is read as
the intended octal. Mined from ansible-lint's `risky-octal`.

Fires MEDIUM on a task whose module is one of `file`, `copy`, `template`, `lineinfile`,
`replace`, `assemble`, `unarchive`, `synchronize`, `ini_file` (any collection prefix) and whose
`mode:` value is an unquoted `[1-7][0-7]{2,3}` with no leading zero. Silent for `"0600"`, `0600`,
`0o600`, symbolic modes (`u=rw,g=,o=`), `preserve`, and templated values.

    - name: install key
      ansible.builtin.copy:
        dest: /etc/ssl/key.pem
        mode: 600

An audited exception is written as `# security: allow-ansible-risky-octal-mode` on a comment line
anywhere in the file. The pragma is file-scoped: it silences every task in that file, not only the
one next to it.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .ansible_no_log_disabled_on_secret_task import iter_ansible_tasks, task_module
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
_PRAGMA = "security: allow-ansible-risky-octal-mode"
_MODULES = frozenset({
    "file", "copy", "template", "lineinfile", "replace", "assemble", "unarchive", "synchronize", "ini_file",
})
_MODE_LINE = re.compile(r"^\s*mode\s*:\s*([1-7][0-7]{2,3})\s*$")


class AnsibleRiskyOctalModeGuard(Guard):
    id = "ansible-risky-octal-mode"
    title = "Ansible file task sets `mode` as an unquoted number that is not read as octal"
    area = "Server hardening"

    # playbook_risky_octal.yml: `mode: 600` on a copy task -> fires ansible-risky-octal-mode.
    canary_plant = CanaryPlant(
        files={
            "playbook_risky_octal.yml": (
                "- hosts: all\n"
                "  tasks:\n"
                "    - name: install tls key\n"
                "      ansible.builtin.copy:\n"
                "        src: key.pem\n"
                "        dest: /etc/ssl/key.pem\n"
                "        mode: 600\n"
            ),
        },
        expects=frozenset({"ansible-risky-octal-mode/unquoted-decimal-mode"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "ansible" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, _SUFFIXES):
            r = rel(root, f)
            if is_nonproduct_path(r, profile.archive_segments):
                continue
            text = read(f)
            if pragma_present(_PRAGMA, text, dialect="yaml"):
                continue
            code = strip_hash_comments(text)
            for task in iter_ansible_tasks(code):
                mod = task_module(task)
                if mod is None or mod.rsplit(".", 1)[-1] not in _MODULES:
                    continue
                for key in (mod, "args"):
                    if key not in task.keys:
                        continue
                    _, body = task.keys[key]
                    for offset, ln in enumerate(body):
                        m = _MODE_LINE.match(ln)
                        if not m:
                            continue
                        value = m.group(1)
                        out.append(Finding(
                            check_id=self.id,
                            severity="medium",
                            title=self.title,
                            location=f"{r}:{self._line_of(code, task.line, ln, offset)}",
                            message=(
                                f"`mode: {value}` is an unquoted number. YAML reads it as the "
                                f"decimal integer {value}, which Ansible applies as octal "
                                f"{oct(int(value))[2:]}, not the intended {value}. Permissions on "
                                "the file end up silently wrong."
                            ),
                            remediation=(
                                f"Quote it with a leading zero: `mode: \"0{value}\"` (or write "
                                f"`0{value}`)."
                            ),
                            rule="ansible-risky-octal-mode/unquoted-decimal-mode",
                            standards=["CWE-732"],
                        ))
        return out

    @staticmethod
    def _line_of(code: str, task_line: int, ln: str, offset: int) -> int:
        lines = code.split("\n")
        for i in range(task_line - 1, len(lines)):
            if lines[i] == ln:
                return i + 1
        return task_line + offset
