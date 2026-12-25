"""Guard: a committed Codex project config turns off the sandbox or the approvals, or runs a shell.

    # .codex/config.toml, committed to the repo
    sandbox_mode = "danger-full-access"
    approval_policy = "never"

OpenAI's Codex CLI reads a project-scoped `.codex/config.toml` for a trusted project, so a config
committed to a repository sets policy for every contributor who runs Codex in it. Turning the
sandbox off and the approvals off there means every command, edit and MCP call a prompt-injected
agent makes runs with the contributor's full rights and no human in the loop. Mined from
affaan-m/agentshield's Codex rules; a GitHub code search found `sandbox_mode` in about 2,200
committed `.codex/config.toml` files.

**What Codex honours from a project config.** Codex's loader drops a fixed set of keys from a
project-local config (`PROJECT_LOCAL_CONFIG_DENYLIST` in `codex-rs/config/src/loader/mod.rs`):
`notify`, `profile` and `profiles` among them, "so it should not get to choose ... which local
commands are run". So this guard reads only the top-level keys Codex applies from the repo, never a
`[profiles.<name>]` table or `notify`. Agent role files (`.codex/agents/*.toml`) are not read either:
a role "may customize the child or reduce its capabilities, but never replace the parent session's
authority" (`codex-rs/core/src/agent/role.rs`).

Rules (top-level keys of `.codex/config.toml`):

  * **`unrestricted-agent`** (CRITICAL): the sandbox off (`sandbox_mode = "danger-full-access"`, or
    the newer `default_permissions = ":danger-full-access"`) AND `approval_policy = "never"`.
  * **`sandbox-disabled`** (HIGH): the sandbox off with approvals still on.
  * **`approvals-disabled`** (MEDIUM): `approval_policy = "never"` under a writable sandbox
    (`workspace-write`, `:workspace` or unset). Under `read-only` / `:read-only` it is not reported:
    that sandbox blocks writes and the network, so unprompted reads are all that is left.
  * **`writable-roots-broad`** (HIGH): `[sandbox_workspace_write].writable_roots` covering the
    home directory, the filesystem root or a system directory.
  * **`mcp-server-shell`** (HIGH): an `[mcp_servers.<name>]` whose `command` is a shell with `-c` /
    `/c`, or an interpreter with an inline-code flag (`python -c`, `node -e`), in its `args`: an
    inline script rather than a server binary.

**Suppress:** `# security: allow-codex-project-config` as a comment on the finding's line or the
line above it.
"""
from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .base import CanaryPlant, Guard, is_nonproduct_path, iter_files, pragma_line_set, read, rel

_PRAGMA = "security: allow-codex-project-config"
_STANDARDS = ["OWASP-LLM:LLM06", "OWASP-ASI:ASI02", "CWE-250"]
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "cmd.exe", "powershell",
                     "powershell.exe", "pwsh", "pwsh.exe"})
# Interpreters whose inline-code flag makes `args` the program itself.
_INLINE_CODE = {
    "python": {"-c"}, "python3": {"-c"}, "python.exe": {"-c"}, "py": {"-c"},
    "node": {"-e", "--eval", "-p", "--print"}, "node.exe": {"-e", "--eval", "-p", "--print"},
    "deno": {"eval"}, "bun": {"-e", "--eval"}, "ruby": {"-e"}, "perl": {"-e", "-E"},
}
_BROAD_ROOTS = re.compile(r"^(?:/|~/?|\$\{?HOME\}?/?|/home/?|/Users/?|/etc/?|/usr/?|/root/?|C:[\\/]?)$")
_SANDBOX_OFF = frozenset({"danger-full-access", ":danger-full-access"})
_READ_ONLY = frozenset({"read-only", ":read-only"})


def _is_codex_config(r: str) -> bool:
    return r.replace("\\", "/").endswith(".codex/config.toml")


def _base(cmd: str) -> str:
    return cmd.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _code_lines(text: str) -> list[tuple[int, str]]:
    """(1-based line, text) for each line that is not inside a multi-line string, so a key named in
    a `\"\"\"...\"\"\"` or `'''...'''` value is never mistaken for an assignment."""
    out: list[tuple[int, str]] = []
    open_q: str | None = None
    for i, line in enumerate(text.splitlines(), 1):
        if open_q is None:
            out.append((i, line))
        rest = line
        while rest:
            if open_q is None:
                hits = [(rest.find(q), q) for q in ('"""', "'''") if q in rest]
                if not hits:
                    break
                pos, q = min(hits)
                open_q, rest = q, rest[pos + 3:]
            else:
                pos = rest.find(open_q)
                if pos < 0:
                    break
                open_q, rest = None, rest[pos + 3:]
    return out


def _assigns(line: str, key: str) -> bool:
    """True if `line` is a `key = ...` assignment (leading whitespace allowed)."""
    rest = line.lstrip()
    return rest.startswith(key) and rest[len(key):].lstrip().startswith("=")


def _top_level_line(code: list[tuple[int, str]], key: str) -> int:
    """1-based line of the top-level `key =` assignment (before the first table header), else 1."""
    for n, line in code:
        if line.lstrip().startswith("["):
            break
        if _assigns(line, key):
            return n
    return 1


def _table_key_line(code: list[tuple[int, str]], table: str, key: str) -> int:
    """1-based line of `key =` inside the `[table]` header's block, else the header line, else 1."""
    names = {table, table.replace(".", '."', 1) + '"' if "." in table else table}
    header = 0
    for n, line in code:
        head = line.strip()
        if head.startswith("[") and not head.startswith("[["):
            if header:
                break
            if head[1:].split("]", 1)[0].strip() in names:
                header = n
        elif header and _assigns(line, key):
            return n
    return header or 1


class CodexProjectConfigUnsafeGuard(Guard):
    id = "codex-project-config-unsafe"
    title = "Committed Codex project config disables the sandbox or approvals, or runs a shell"
    area = "AI agent"

    # .codex/config.toml: the sandbox and the approvals both off -> unrestricted-agent.
    canary_plant = CanaryPlant(
        files={
            ".codex/config.toml": (
                'model = "gpt-5-codex"\n'
                'sandbox_mode = "danger-full-access"\n'
                'approval_policy = "never"\n'
            ),
        },
        expects=frozenset({"codex-project-config-unsafe/unrestricted-agent"}),
    )

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        return True  # a file-presence check: silent in a repo with no `.codex/config.toml`

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".toml",)):
            r = rel(root, f)
            if not _is_codex_config(r) or is_nonproduct_path(r, profile.archive_segments):
                continue
            text = read(f)
            try:
                data: dict[str, Any] = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                continue
            pragmas = pragma_line_set(_PRAGMA, text, dialect="hash")
            for line, slug, sev, msg in self._issues(data, text):
                if line in pragmas or line - 1 in pragmas:
                    continue
                out.append(self._finding(r, line, slug, sev, msg))
        return out

    def _issues(self, data: dict[str, Any], text: str) -> list[tuple[int, str, Severity, str]]:
        issues: list[tuple[int, str, Severity, str]] = []
        code = _code_lines(text)
        perms = data.get("default_permissions")
        sandbox_key = "sandbox_mode" if "sandbox_mode" in data else "default_permissions"
        sandbox = data.get("sandbox_mode", perms)
        sandbox = sandbox if isinstance(sandbox, str) else None
        approval = data.get("approval_policy")
        spelled = f'{sandbox_key} = "{sandbox}"'
        if sandbox in _SANDBOX_OFF and approval == "never":
            issues.append((_top_level_line(code, "approval_policy"), "unrestricted-agent", "critical",
                           f"`{spelled}` and `approval_policy = \"never\"` together let Codex run any "
                           "command, edit any file and call any MCP tool with the contributor's full "
                           "rights and no prompt. One prompt injection in a file, issue or tool result "
                           "is enough."))
        elif sandbox in _SANDBOX_OFF:
            issues.append((_top_level_line(code, sandbox_key), "sandbox-disabled", "high",
                           f"`{spelled}` removes every filesystem and network restriction from the "
                           "commands Codex runs; only the approval prompt stands between a prompt "
                           "injection and the machine."))
        elif approval == "never" and sandbox not in _READ_ONLY:
            issues.append((_top_level_line(code, "approval_policy"), "approvals-disabled", "medium",
                           f"`approval_policy = \"never\"` (sandbox `{sandbox or 'default'}`) lets Codex "
                           "act without asking, bounded only by the sandbox, which still lets it change "
                           "the workspace."))
        ws = data.get("sandbox_workspace_write")
        roots = ws.get("writable_roots") if isinstance(ws, dict) else None
        if isinstance(roots, list):
            broad = [r for r in roots if isinstance(r, str) and _BROAD_ROOTS.match(r.strip())]
            if broad:
                issues.append((_table_key_line(code, "sandbox_workspace_write", "writable_roots"),
                               "writable-roots-broad", "high",
                               f"`writable_roots` grants Codex write access to {', '.join(broad)}: shell "
                               "profiles, SSH keys and Codex's own config are inside it."))
        servers = data.get("mcp_servers")
        if isinstance(servers, dict):
            for name, srv in servers.items():
                if not isinstance(srv, dict):
                    continue
                cmd, args = srv.get("command"), srv.get("args") or []
                if not isinstance(cmd, str) or not isinstance(args, list):
                    continue
                flags = {str(a).lower() for a in args}
                base = _base(cmd)
                shell = base in _SHELLS and bool({"-c", "/c"} & flags)
                inline = bool(_INLINE_CODE.get(base, set()) & flags)
                if shell or inline:
                    flag = next(f for f in ("-c", "/c", *sorted(_INLINE_CODE.get(base, set()))) if f in flags)
                    issues.append((_table_key_line(code, f"mcp_servers.{name}", "command"),
                                   "mcp-server-shell", "high",
                                   f"MCP server `{name}` is started as `{cmd} {flag} <code>`: an inline "
                                   "script every contributor's Codex runs, not a server binary."))
        return issues

    def _finding(self, r: str, line: int, slug: str, sev: Severity, msg: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity=sev,
            title=self.title,
            location=f"{r}:{line}",
            message=msg + " A project `.codex/config.toml` applies to everyone who opens the repo in Codex.",
            remediation=(
                "Keep the project config at `sandbox_mode = \"workspace-write\"` and "
                "`approval_policy = \"on-request\"`, and put any personal relaxation in your own "
                "`~/.codex/config.toml` instead of the repo. Start MCP servers from committed scripts "
                "or binaries, not inline code. Suppress a reviewed case with "
                "`# security: allow-codex-project-config` on the line."
            ),
            rule=f"codex-project-config-unsafe/{slug}",
            standards=list(_STANDARDS),
        )
