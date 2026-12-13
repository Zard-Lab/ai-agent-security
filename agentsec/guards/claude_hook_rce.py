"""Guard: a Claude Code hook command interpolates a shell variable with no quoting, or is
defined in `.claude/settings.local.json` rather than the checked-in, reviewed `settings.json` —
CVE-2025-59536 (checklist §8, new item; agent-audit-kit's `hook_rce.py` AAK-HOOK-RCE-001/003).

Claude Code hooks (`.claude/settings.json`'s `hooks` key: `PreToolUse`/`PostToolUse`/etc, each
mapping to `[{"matcher": ..., "hooks": [{"type": "command", "command": "..."}]}]`) run a shell
command on tool-use events. CVE-2025-59536 disclosed two ways this becomes remote code execution:

  1. **`unquoted-variable-interpolation`** (HIGH): a hook's `command` string interpolates a shell
     variable (`$VAR`/`${VAR}`) with NO surrounding quotes at all. An unquoted expansion is
     subject to word-splitting and glob expansion — if the variable's value is attacker/tool-input
     influenced and contains whitespace or shell metacharacters, it can inject additional
     arguments or commands. (A `"$VAR"` — double-quoted — expansion is the safer idiom this rule
     does not flag; word-splitting/globbing is suppressed, though command substitution inside the
     value is still possible — see "Known bypasses".)
  2. **`settings-local-hooks-pre-trust`** (HIGH): `.claude/settings.local.json` — the personal,
     typically-gitignored override file, NOT the checked-in `settings.json` a team reviews —
     itself defines a `hooks` key. A hook planted there runs on the next tool-use event without
     going through the same review path a checked-in `settings.json` change would.

**Deliberately not ported: a third AAK rule** (`shell:true`/dynamic-string execution in an
externally-referenced hook SCRIPT's own source) — that requires resolving and reading whatever
file the hook's `command` field points at (an external, potentially non-Python/JSON file with its
own language and quoting rules), which is a different, already-covered concern
(`js-command-injection`/`command_injection` already flag `shell: true`/`shell=True` with a dynamic
command in the SCRIPT itself, wherever it lives) rather than something specific to the hook
JSON wiring this guard focuses on.

A third rule covers the same files' `env` map (mined from superagent's documented setup, which tells
users to put their API key there):

  3. **`env-credential-literal`** (HIGH in `settings.json`, MEDIUM in `settings.local.json`): an
     `env` entry whose NAME is credential-shaped (last segment key/token/secret/password, e.g.
     `SUPERAGENT_API_KEY`, `FOO_AUTH_TOKEN`) and whose VALUE is a literal of 16+ characters that is
     not a placeholder (`your_api_key_here`, `${VAR}`, `<...>`, `changeme`, `xxxx`) or a path. The
     checked-in file is shared with every collaborator and the git history; the local override is
     usually gitignored, hence the lower severity. The value is never echoed into the finding.

A fourth rule covers a hook that fetches code and runs it:

  4. **`download-and-execute-hook`** (HIGH): a hook `command` that downloads something and executes
     it in the same command, so every session or tool call runs whatever the remote host serves
     that day. Four shapes: a fetcher piped into an interpreter that reads code on stdin, through
     any filter stages (`curl ... | bash`, `| /usr/bin/env bash`, `| sudo -u root sh`,
     `| bash -`, `| python3 -`, `| gunzip | sh`, `wget -qO- ... | sh`, `iwr ... | iex`); a
     command or process substitution fed to a shell or interpreter (`bash -c "$(curl ...)"`,
     `bash -lc`, `bash --login -c`, `eval "$(curl ...)"`, `source <(curl ...)`,
     `python <(curl ...)`); a fetch to a file that the same command then runs (`curl -o F`,
     `-sSLo F`, `-O`, a plain `wget URL`, `iwr -OutFile F`, `> F`, then `sh F`, `./F`,
     `python3 F`); and an inline interpreter that evals a fetched body
     (`python -c "exec(urlopen(...).read())"`). The interpreter's own flags decide whether it runs
     stdin: `bash -x`, `bash -s -- args` and `python3 -u` do, while code in an argument
     (`sh -c`, `python3 -c`, `perl -ne`), a syntax check (`sh -n`) and a script argument
     (`| bash ./post.sh`) do not; a syntax check also runs no substituted fetch
     (`sh -n "$(curl ...)"`, `perl -c`, `node --check`). Every command segment is read, so a
     leading `echo ok &&` or `grep -q x f ||` hides nothing, and a command continued onto the next
     line (a backslash-newline, or a trailing `|`, `&&`, `||`) reads as one line, in the hook and
     inside a quoted `bash -c '...'` script. Fetching alone (`curl -o data.json`), piping into a
     filter (`| jq`, `| python -m json.tool`, `| shellcheck`), a `#` comment, the quoted argument
     of a text-only verb (`git log --grep='curl x | sh'`, `echo 'curl x | bash'`), and a fetcher
     word in the arguments of a printing or searching verb (`echo curl x | bash` hands bash the
     words `curl x`, a local command line, not a downloaded body; `grep curl f | sh`) stay silent,
     as does the body of a heredoc that `cat` or a text-only verb reads (`cat <<EOF ... EOF`). A
     printing verb that substitutes a fetch still fires (`echo "$(curl ...)" | bash`,
     `cat <(curl ...) | sh`), as does a heredoc a shell reads (`bash <<EOF`) or that is piped on
     (`cat <<EOF | sh`). A fetched file handed to an interpreter fires even when its name looks
     like data (`curl -o out.json ... && python3 out.json` runs it as code). The message names the
     event, the shape and the URL hosts only, never the command text, which often carries a
     token. `curl_pipe_to_shell` reads Dockerfiles, shell files, Python strings and workflow
     steps, and neither it nor the two other Claude guards read `hooks[*].command` in
     `.claude/settings*.json`, so this shape was not caught anywhere.

     Known limits (command text, not shell grammar): a download and a run split across two
     hooks; a fetcher or shell behind a variable (`$FETCHER url | sh`, `| $SHELL`); a brace group
     (`{ curl ...; } | sh`); wrappers other than `sudo`/`doas`/`env`/`exec`/`command`/`nohup`/
     `time` on the receiving end of a pipe (`| timeout 30 bash`, `| xargs`, `| sudo -s`,
     `ssh host`); an archive unpacked then run (`wget x.tar.gz && tar xf ... && ./install.sh`); a
     fetched file written via `tee`, curl's `-J`/`--output-dir`, or a path the run spells
     differently; a script assembled as text and then run: a download pipeline printed into a
     shell (`echo 'curl ... | sh' | bash`, whose quoted text is blanked as data) or written by a
     `cat <<EOF > a.sh` heredoc and run later; other download tools (`certutil`, `bitsadmin`,
     `Start-BitsTransfer`, `aria2c`); a vendored script that downloads and runs; and package
     runners (`npx -y pkg@latest`, `uvx`). Tokens split on whitespace, so a `-o F` inside a quoted
     header value is still read as an output flag, and a `|` or `;` inside a quoted argument of a
     non-text verb still splits the pipeline (it is how `bash -c "curl ... | sh"` is caught); only
     the `_TEXT_VERBS` list has its quoted text blanked. A heredoc delimiter must start with a
     letter or `_`, and a `<<` inside an arithmetic `$((a<<b))` with a letter operand reads as a
     heredoc opener; if `cat` or a text-only verb leads that command, the lines after it are
     dropped up to a line equal to `b`.

Suppress an audited case with a top-level `"//": "security: allow-claude-hook-rce"` string
anywhere in the JSON document (JSON has no comment syntax).
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .base import CanaryPlant, Guard, is_nonproduct_path, iter_files_named, pragma_present, read, rel

# `.claude/settings*.json` has no comment syntax (the documented opt-out is a `"//"` string value), so its
# pragma is matched on the raw text by contract (`dialect=None`, #1040 T5).
_PRAGMA = "security: allow-claude-hook-rce"

_STD_UNQUOTED = ["CWE-78", "CWE-88"]
_STD_LOCAL_HOOKS = ["CWE-284", "OWASP:A01"]
_STD_ENV_CRED = ["OWASP:A02", "CWE-798"]
_STD_DOWNLOAD_EXEC = ["CWE-494", "CWE-829", "OWASP:A08"]

_CRED_LAST_SEGMENTS = frozenset({"key", "token", "secret", "password", "passwd", "apikey", "pat"})
_MIN_CRED_LEN = 16
_PLACEHOLDER_RE = re.compile(
    r"your[_\-\s]|<[^>]*>|\$|%\w+%|change[_\-]?me|placeholder|example|replace|insert|dummy|"
    r"redacted|xxx|\*{3,}|\.{3}|^(?:null|none|undefined|true|false)$",
    re.IGNORECASE,
)
_PATHISH_RE = re.compile(r"^(?:[/~.]|[A-Za-z]:[\\/])|\.(?:pem|key|json|txt|crt|p12|pfx|der)$", re.IGNORECASE)


def _load(raw: str) -> dict[str, Any] | None:
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):  # a deeply nested file must not crash the guard
        return None
    return data if isinstance(data, dict) else None


def _iter_hook_commands(data: dict[str, Any]) -> list[tuple[str, str]]:
    """Every `(event, command)` pair under `hooks.<event>[*].hooks[*]`."""
    out: list[tuple[str, str]] = []
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return out
    for event, entries in hooks.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            inner = entry.get("hooks")
            if not isinstance(inner, list):
                continue
            for h in inner:
                if isinstance(h, dict) and isinstance(h.get("command"), str):
                    out.append((str(event), h["command"]))
    return out


def _unquoted_variable_refs(command: str) -> list[str]:
    """`$VAR`/`${VAR}` references in `command` that sit OUTSIDE any single- or double-quoted
    span — a real quote-state walk (not a per-character lookaround), so a variable in the middle
    of a longer double-quoted string (`"prefix $VAR suffix"`) is correctly recognized as quoted."""
    out: list[str] = []
    quote: str | None = None
    i, n = 0, len(command)
    while i < n:
        ch = command[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            i += 1
            continue
        if ch == "$" and i + 1 < n and (command[i + 1].isalpha() or command[i + 1] in "_{"):
            start = i
            i += 1
            if i < n and command[i] == "{":
                i += 1
                while i < n and command[i] != "}":
                    i += 1
                i += 1
            else:
                while i < n and (command[i].isalnum() or command[i] == "_"):
                    i += 1
            out.append(command[start:i])
            continue
        i += 1
    return out


# --- download-and-execute-hook -----------------------------------------------------------------
# Token-level checks over a lightly normalised command (`_shell_view`) rather than one large regex:
# each interpreter's own flags decide whether it reads code from stdin, and the ReDoS-lint surface
# stays at a few bounded patterns. A pipeline is split on raw `|` and command boundaries, so a
# pipe inside a quoted `bash -c "..."` / `powershell -c "..."` argument still counts as one.

# A fetcher: curl / wget and the PowerShell aliases.
_FETCH = r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)"
_FETCH_WORD = re.compile(rf"\b{_FETCH}\b", re.IGNORECASE)
_FETCHERS = frozenset({"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"})
_PS_FETCHERS = frozenset({"iwr", "irm", "invoke-webrequest", "invoke-restmethod"})
# A command or process substitution that fetches: `$(curl ...)`, `<(wget ...)`, the backtick
# spelling. Whether a shell or interpreter then runs it is decided per word by
# `_substitution_runs_fetch`, so the interpreter's own flags (`bash -lc`, `sh -n`) count.
_SUBST_FETCH = re.compile(rf"(?:\$\(|<\(|`)\s*(?:sudo\s+)?{_FETCH}\b", re.IGNORECASE)
# PowerShell: `iex (iwr ...)`, `iex(irm ...)`, `Invoke-Expression (New-Object Net.WebClient).DownloadString(...)`.
_PS_IEX_FETCH = re.compile(
    rf"\b(?:iex|invoke-expression)\b\s*\(?\s*\(?\s*(?:{_FETCH}\b|new-object\s+(?:system\.)?net\.webclient)",
    re.IGNORECASE,
)
# An interpreter one-liner that evaluates a fetched body: an `exec(`/`eval(` call and, later on the
# same line, a fetch API. Two patterns searched in sequence (`_evaluates_fetched_body`) rather than
# one `exec\(.*?urlopen` pattern, which rescans the rest of the line from every `exec(` and goes
# quadratic on a line of repeated calls.
_EVAL_CALL = re.compile(r"\b(?:exec|eval)\s*\(", re.IGNORECASE)
_FETCH_API = re.compile(r"\b(?:urlopen|urlretrieve|requests\.get|http\.get|https\.get|fetch)\b", re.IGNORECASE)
# Command boundaries: `&&`, `||`, `;`, a newline, and a lone `&` (background), but not the `&` of a
# redirection (`2>&1`, `&>log`) or of `|&`.
_CMD_BOUNDARY = re.compile(r"&&|\|\||[;\n]|(?<![<>|])&(?![>&])")
# The host of a URL, for the finding message (userinfo is split off afterwards).
_URL_HOST = re.compile(r"\b(?:https?|ftp)://([^\s/'\"?#<>|;&`()]{1,253})", re.IGNORECASE)

# A verb that only prints, searches or records text: the shell metacharacters inside one of its
# quoted arguments are data (`git log --grep='curl x | sh'`), so `_shell_view` blanks them.
_TEXT_VERBS = frozenset({
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack", "git", "logger", "notify-send", "jq",
})
# A verb whose arguments and stdin are data it prints, searches or records, never code it runs.
# A fetcher word in one of its arguments (`echo curl x | bash`, `grep curl f | sh`) is text, so
# only a fetch it substitutes (`echo "$(curl ...)" | bash`) counts, and a heredoc it reads
# (`cat <<EOF`) is blanked by `_shell_view`.
_DATA_VERBS = _TEXT_VERBS | {"cat"}
_QUOTED_META = str.maketrans(dict.fromkeys("|;&<>()$`", "_"))
_TOKEN_TRIM = "\"'()`"  # nosec B105 (characters trimmed off a shell word, not a credential)
# Characters that end a command word in `_shell_view`.
_WORD_END = "|;&\n'\"<>"

_WRAPPERS = frozenset({"sudo", "doas", "env", "exec", "command", "nohup", "time"})
# Wrapper flags whose value is the next token (`sudo -u root sh`, `env -u VAR sh`).
_WRAPPER_VALUE_FLAGS = frozenset({"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "-r", "-t"})

_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "fish"})
# Per interpreter family: (short-flag letters that put the code in an argument or only check the
# syntax, so stdin is NOT run; short-flag letters that take a value, the rest of the token or else
# the next token). `bash -c CODE`, `sh -n`, `python -c/-m`, `perl -e/-E/-c` (so `perl -ne`),
# `ruby -e/-c`, `node -e/-p/-c` and `php -r/-l` leave the download unrun; `bash -x`, `bash -e`,
# `python3 -u` and `perl -w` still run it.
_INTERP_FLAGS: dict[str, tuple[str, str]] = {
    "shell": ("cn", "oO"),
    "python": ("cm", "WX"),
    "perl": ("eEc", "MmIdDCix"),
    "ruby": ("ec", "rICEFKTWx"),
    "node": ("epc", "r"),
    "php": ("rlBREF", "dczt"),
}
_LONG_NO_STDIN = frozenset({"--command", "--no-execute", "--eval", "--print", "--check", "--version", "--help"})
# For a substituted fetch (`bash -lc "$(curl ...)"`): the short-flag letters that only check the
# syntax, so the substituted text is never run (`sh -n`, `perl -c`, `ruby -c`, `node -c`, `php -l`),
# and the long flags that do the same or stop before running anything.
_SUBST_NO_EXEC = {"shell": "n", "perl": "c", "ruby": "c", "node": "c", "php": "l"}
_LONG_NO_EXEC = frozenset({"--check", "--version", "--help"})
_LONG_WITH_VALUE = frozenset({"--rcfile", "--init-file", "--require", "--import", "--loader"})
_PS_CODE_ARG = frozenset({"-c", "-command", "-f", "-file"})
_PS_ENCODED = frozenset({"-e", "-ec", "-enc", "-encodedcommand"})
_PS_WITH_VALUE = frozenset({
    "-ep", "-ex", "-executionpolicy", "-w", "-windowstyle", "-wd", "-workingdirectory",
    "-if", "-inputformat", "-of", "-outputformat", "-settingsfile", "-configurationname",
})
# Fetcher short flags that take a value, so a header, user or data value is never read as the
# output file (curl `-o F`, wget `-O F`; wget's own `-o` is its log file).
_CURL_VALUE_LETTERS = "AbcCdDeEFHKmoPQrTuUwxXyYz"
_WGET_VALUE_LETTERS = "aABDeiIlOoPQRtTUwX"


def _cmd_name(token: str) -> str:
    """The command name of a token: `/usr/bin/env` is `env`; a Windows path and `.exe` work too."""
    name = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def _tokens(text: str) -> list[str]:
    """Whitespace tokens with surrounding quotes, parentheses and backticks trimmed."""
    return [t for t in (w.strip(_TOKEN_TRIM) for w in text.split()) if t]


def _is_line_continuation(text: str, i: int) -> int:
    """How many characters a backslash-newline at `text[i]` spans (2, or 3 for `\\r\\n`), else 0."""
    if text.startswith("\\\n", i):
        return 2
    return 3 if text.startswith("\\\r\n", i) else 0


def _join_continuations(text: str) -> str:
    """The text of a quoted argument with its line continuations joined: a backslash-newline is
    removed, and a newline after a trailing `|` or `&` (`curl x |` newline `sh`) becomes a space.
    Used on a quoted span, which `bash -c '...'` runs as a script of its own."""
    out: list[str] = []
    open_op = False
    i, n = 0, len(text)
    while i < n:
        skip = _is_line_continuation(text, i)
        if skip:
            i += skip
            continue
        ch = text[i]
        if ch == "\\":
            out.append(text[i:i + 2])
            i, open_op = i + 2, False
            continue
        if ch == "\n" and open_op:
            out.append(" ")
        else:
            out.append(ch)
            if ch in "|&":
                open_op = True
            elif not ch.isspace():
                open_op = False
        i += 1
    return "".join(out)


def _heredoc_opener(command: str, i: int) -> tuple[str, bool, int] | None:
    """`(delimiter, strip_tabs, end)` for a heredoc opener `<<WORD` / `<<-'WORD'` at `command[i]`,
    or None (not `<<`, or a delimiter that does not start with a letter or `_`, which keeps an
    arithmetic `$((1<<2))` from reading as one). The caller has already ruled out a `<<<`."""
    if not command.startswith("<<", i):
        return None
    j = i + 2
    strip_tabs = command.startswith("-", j)
    j += strip_tabs
    while j < len(command) and command[j] in " \t":
        j += 1
    k = j
    while k < len(command) and not command[k].isspace() and command[k] not in "|;&<>()":
        k += 1
    delimiter = command[j:k].replace("'", "").replace('"', "").replace("\\", "")
    if not delimiter or not (delimiter[0].isalpha() or delimiter[0] == "_"):
        return None
    return delimiter, strip_tabs, k


def _skip_heredoc_bodies(command: str, pos: int, heredocs: list[tuple[str, bool]]) -> int:
    """The index just past the bodies of `heredocs`, read in order from `pos` (the start of the
    line after their opener). Each body ends at a line equal to its delimiter (leading tabs
    dropped for `<<-`), or at the end of the command, as the shell reads it. One forward pass."""
    n = len(command)
    for delimiter, strip_tabs in heredocs:
        while pos < n:
            end = command.find("\n", pos)
            stop = n if end < 0 else end
            line = command[pos:stop].rstrip("\r")
            pos = stop + 1
            if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                break
    return min(pos, n)


def _shell_view(command: str) -> str:
    """The command as the detectors read it, in one linear pass:

    - a `#` comment (starting a word, outside quotes) is dropped to the end of its line;
    - the shell metacharacters inside a quoted argument of a `_TEXT_VERBS` command are blanked
      (a double-quoted span holding `$(` or a backtick keeps its text, because the shell still runs
      that substitution);
    - line continuations are joined, so a split line reads as one command: a backslash-newline is
      removed, and a newline after a trailing `|`, `&&` or `||` becomes a space (a newline after a
      complete command still ends it, so `curl x` newline `sh ./local.sh` stays two commands);
    - the body of a heredoc read by a `_DATA_VERBS` command (`cat <<EOF ... EOF`) is dropped, since
      it is text; a heredoc read by anything else (`bash <<EOF`), or one whose opener line pipes on
      (`cat <<EOF | sh`), keeps its body, which then reads as commands."""
    out: list[str] = []
    verb, at_verb = "", True
    open_op = False  # the last thing outside quotes was `|` or `&`, so a newline continues the command
    heredocs: list[tuple[str, bool]] = []  # heredocs opened on the current line
    keep_bodies = False
    i, n = 0, len(command)
    while i < n:
        ch = command[i]
        skip = _is_line_continuation(command, i)
        if skip:
            i += skip
            continue
        if ch == "\\" and not at_verb:  # an escaped character is literal: `\"` opens no quote
            out.append(command[i:i + 2])
            i, open_op = i + 2, False
            continue
        if ch in "'\"":
            j = i + 1
            while j < n and command[j] != ch:
                j += 2 if ch == '"' and command[j] == "\\" else 1
            body = _join_continuations(command[i + 1:j])
            if verb in _TEXT_VERBS and (ch == "'" or ("$(" not in body and "`" not in body)):
                body = body.translate(_QUOTED_META)
            out.append(ch + body + command[j:j + 1])
            i, at_verb, open_op = j + 1, False, False
            continue
        if ch == "#" and (i == 0 or command[i - 1] in " \t\n;&|("):
            j = command.find("\n", i)
            if j < 0:
                break
            i = j
            continue
        if ch == "<":
            if command.startswith("<<<", i):  # a here-string: its `<<` is not a heredoc opener
                out.append("<<<")
                i, open_op = i + 3, False
                continue
            opener = _heredoc_opener(command, i)
            if opener:
                heredocs.append(opener[:2])
                keep_bodies = keep_bodies or verb not in _DATA_VERBS
                out.append(command[i:opener[2]])
                i, open_op = opener[2], False
                continue
        if ch == "\n":
            if heredocs and not keep_bodies:
                i = _skip_heredoc_bodies(command, i + 1, heredocs)
                out.append("\n")
                verb, at_verb, open_op = "", True, False
                heredocs = []
                continue
            if not heredocs and open_op:
                out.append(" ")
                i += 1
                continue
            heredocs, keep_bodies = [], False
        if ch in "|;&\n":
            verb, at_verb = "", True
            open_op = ch in "|&"
            keep_bodies = keep_bodies or (ch == "|" and bool(heredocs))
        elif at_verb and not ch.isspace() and ch not in "<>":
            j = i + 1
            while j < n and not command[j].isspace() and command[j] not in _WORD_END:
                if _is_line_continuation(command, j):
                    break
                j += 1
            verb, at_verb, open_op = _cmd_name(command[i:j]), False, False
            out.append(command[i:j])
            i = j
            continue
        elif not ch.isspace():
            open_op = False
        out.append(ch)
        i += 1
    return "".join(out)


def _is_assignment(token: str) -> bool:
    name, eq, _ = token.partition("=")
    return bool(eq and name) and not name[0].isdigit() and name.replace("_", "a").isalnum()


def _skip_wrappers(tokens: list[str]) -> int:
    """The index of the command word, past leading `VAR=value` assignments and launch wrappers
    (`sudo -u root`, `env`, `nohup`)."""
    i = 0
    while i < len(tokens):
        if _is_assignment(tokens[i]):
            i += 1
            continue
        if _cmd_name(tokens[i]) not in _WRAPPERS:
            break
        i += 1
        while i < len(tokens) and tokens[i].startswith("-"):
            flag = tokens[i]
            i += 1
            if flag == "--":
                break
            if flag in _WRAPPER_VALUE_FLAGS:
                i += 1
    return i


def _strip_wrappers(tokens: list[str]) -> list[str]:
    return tokens[_skip_wrappers(tokens):]


def _is_data_verb_segment(tokens: list[str]) -> bool:
    """The segment's command (past wrappers) only prints, searches or records text."""
    rest = _strip_wrappers(tokens)
    return bool(rest) and _cmd_name(rest[0]) in _DATA_VERBS


def _stage_fetches(stage: str) -> bool:
    """One pipeline stage writes a download to its stdout. A fetcher word in a `_DATA_VERBS`
    command's arguments is text (`echo curl x | bash` hands bash the words `curl x`, not a
    downloaded body), so there only a substituted fetch counts (`echo "$(curl ...)" | bash`)."""
    if not _FETCH_WORD.search(stage):
        return False
    if _is_data_verb_segment(_tokens(stage.lstrip("&"))):
        return bool(_SUBST_FETCH.search(stage))
    return True


def _interp_family(name: str) -> str:
    """`bash`/`sh`/... -> `shell`, `python3.12` -> `python`, `pwsh` -> `powershell`; else ``."""
    base = name.rstrip("0123456789.")
    if base in _SHELLS:
        return "shell"
    if base in ("python", "pypy"):
        return "python"
    if base in ("perl", "ruby", "node", "php"):
        return base
    if base in ("pwsh", "powershell"):
        return "powershell"
    if base in ("iex", "invoke-expression"):
        return "iex"
    return ""


def _redirect_skip(arg: str) -> int:
    """0 when `arg` is not a redirection; else how many tokens it spans (`>log` 1, `> log` 2)."""
    target = arg.lstrip("0123456789&")
    if target[:1] not in ("<", ">"):
        return 0
    return 1 if target.strip("<>&") else 2


def _powershell_reads_stdin(args: list[str]) -> bool:
    i = 0
    while i < len(args):
        arg = args[i].lower()
        i += 1
        if _redirect_skip(arg):
            i += _redirect_skip(arg) - 1
        elif arg in _PS_CODE_ARG:
            return i < len(args) and args[i] == "-"
        elif arg in _PS_ENCODED:
            return False
        elif arg in _PS_WITH_VALUE:
            i += 1
        elif not arg.startswith("-"):
            return False
    return True


def _reads_code_from_stdin(stage: str) -> bool:
    """True when one pipeline stage is an interpreter that runs the code it reads on stdin: bare
    (`| bash`, `| /usr/bin/env python3`, `| sudo -u root sh`), with flags that keep it reading stdin
    (`bash -x`, `bash -s -- args`, `python3 -u`, `python3 -`), or PowerShell's `iex`. A script
    argument (`| bash ./post.sh`), code in an argument (`sh -c`, `python3 -c`, `perl -ne`) and a
    syntax check (`sh -n`) do not run the download."""
    tokens = _strip_wrappers(_tokens(stage.lstrip("&")))
    if not tokens:
        return False
    family = _interp_family(_cmd_name(tokens[0]))
    if not family:
        return False
    if family == "iex":
        return True
    args = tokens[1:]
    if family == "powershell":
        return _powershell_reads_stdin(args)
    code_letters, value_letters = _INTERP_FLAGS[family]
    stdin_forced = False  # `sh -s`: read the script from stdin, the words after it are its args
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        skip = _redirect_skip(arg)
        if skip:
            i += skip - 1
            continue
        if arg in ("-", "--"):
            more = i < len(args)
            if family == "shell":  # to a shell `-` is `--`: a following word is a script path
                return stdin_forced or not more
            return arg == "-" or not more
        if arg.startswith("--"):
            name = arg.split("=", 1)[0]
            if name in _LONG_NO_STDIN:
                return False
            if name in _LONG_WITH_VALUE and "=" not in arg:
                i += 1
            continue
        if arg.startswith("-"):
            letters = arg[1:]
            for k, letter in enumerate(letters):
                if letter in code_letters:
                    return False
                if family == "shell" and letter == "s":
                    stdin_forced = True
                if letter in value_letters:
                    if k == len(letters) - 1:
                        i += 1
                    break
            continue
        return family == "shell" and stdin_forced  # a positional word: the script, or `-s` args
    return True


def _pipes_download_into_interpreter(view: str) -> bool:
    """A fetcher's output reaching an interpreter's stdin in one pipeline, through any filter
    stages in between (`curl ... | tee a | bash`, `| gunzip | sh`, `| base64 -d | bash`)."""
    for pipeline in _CMD_BOUNDARY.split(view):
        fetched = False
        for stage in pipeline.split("|"):
            if fetched and _reads_code_from_stdin(stage):
                return True
            fetched = fetched or _stage_fetches(stage)
    return False


def _words(text: str) -> list[tuple[int, str]]:
    """Whitespace-separated words of `text` with their start offsets."""
    out: list[tuple[int, str]] = []
    i, n = 0, len(text)
    while i < n:
        if text[i].isspace():
            i += 1
            continue
        j = i
        while j < n and not text[j].isspace():
            j += 1
        out.append((i, text[i:j]))
        i = j
    return out


def _substituted_fetch_runs(
    segment: str, words: list[tuple[int, str]], k: int, family: str,
) -> tuple[bool, int]:
    """Whether the command word `words[k]` (a shell, an interpreter, `eval`, `source` or `.`) runs a
    substituted fetch, and the index of the first word after the ones it read. Its flags are
    walked: a syntax check (`sh -n`, `perl -c`, `node --check`) runs nothing; combined and long
    flags (`bash -lc`, `bash --login -c`, `bash -euo pipefail -c`) are skipped, as is a flag's
    value. Its first other word is the code (`-c`), the script, or the sourced file: it fires when
    that word is the substitution (`"$(curl ...)"`, `<(curl ...)`)."""
    no_exec = _SUBST_NO_EXEC.get(family, "")
    value_letters = _INTERP_FLAGS[family][1] if family in _INTERP_FLAGS else ""
    i = k + 1
    while i < len(words):
        offset, word = words[i]
        i += 1
        lead = len(word) - len(word.lstrip("\"'"))
        if _SUBST_FETCH.match(segment, offset + lead):
            return True, i
        token = word.strip(_TOKEN_TRIM)
        skip = _redirect_skip(token)
        if skip:
            i += skip - 1
        elif token == "--":  # nosec B105 (the end-of-options marker, not a credential)
            continue
        elif token.startswith("--"):
            name = token.split("=", 1)[0]
            if name in _LONG_NO_EXEC:
                return False, i
            if name in _LONG_WITH_VALUE and "=" not in token:
                i += 1
        elif token.startswith("-") and len(token) > 1:
            letters = token[1:]
            for idx, letter in enumerate(letters):
                if letter in no_exec:
                    return False, i
                if letter in value_letters:
                    if idx == len(letters) - 1:
                        i += 1
                    break
        else:
            return False, i
    return False, i


def _substitution_runs_fetch(view: str) -> bool:
    """A shell or interpreter that runs a fetch handed over by command or process substitution:
    `bash -c "$(curl ...)"`, `bash -lc "$(curl ...)"`, `eval "$(wget ...)"`, `source <(curl ...)`,
    `. <(curl ...)`, `python <(curl ...)`, the backtick spelling, also after a wrapper the
    `_WRAPPERS` list does not know (`timeout 30 bash -c "$(curl ...)"`). A segment led by a
    `_DATA_VERBS` command is text, and a script argument (`bash ./run.sh <(curl ...)`, where the
    fetched text is only an argument) does not run the download. Each word is walked at most once
    per segment: a command word inside the words an earlier walk read is skipped."""
    for part in _CMD_BOUNDARY.split(view):
        for segment in part.split("|"):
            if not _SUBST_FETCH.search(segment):
                continue
            words = _words(segment)
            trimmed = [word.strip(_TOKEN_TRIM) for _, word in words]
            if _is_data_verb_segment(trimmed):
                continue
            names = [_cmd_name(token) for token in trimmed]
            walked = 0
            for k, name in enumerate(names):
                if k < walked:
                    continue
                family = _interp_family(name)
                if name in ("eval", "source", ".") or family not in ("", "powershell", "iex"):
                    runs, walked = _substituted_fetch_runs(segment, words, k, family)
                    if runs:
                        return True
    return False


def _url_basename(url: str) -> str:
    path = url.split("://", 1)[-1].split("?", 1)[0].split("#", 1)[0]
    return path.rsplit("/", 1)[-1] if "/" in path else ""


def _fetch_outputs(tokens: list[str]) -> set[str]:
    """The files one fetch writes; `tokens[0]` is the fetcher. `curl -o F` (also `-sSLo F`, `-oF`,
    `--output F`), `curl -O`/`--remote-name` and a plain `wget URL` (both save under the URL's last
    path segment, under `wget -P DIR` too), `wget -O F`, `iwr -OutFile F`, and `> F`. A `-O -` or
    `-qO-` is stdout and writes no file."""
    tool = _cmd_name(tokens[0])
    value_letters = _CURL_VALUE_LETTERS if tool == "curl" else _WGET_VALUE_LETTERS if tool == "wget" else ""
    names: set[str] = set()
    urls: list[str] = []
    remote_name = tool == "wget"
    prefix = ""
    args = tokens[1:]
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        target = arg.lstrip("0123456789")
        if target.startswith(">"):
            value = target.lstrip(">")
            if not value and i < len(args):
                value, i = args[i], i + 1
            names.add(value)
        elif "://" in arg:
            urls.append(arg)
        elif tool in _PS_FETCHERS:
            low = arg.lower()
            if len(low) >= 5 and "-outfile".startswith(low) and i < len(args):
                names.add(args[i])
                i += 1
        elif arg.startswith("--"):
            key, eq, value = arg.partition("=")
            if key in ("--output", "--output-document", "--directory-prefix") and not eq and i < len(args):
                value, i = args[i], i + 1
            if key in ("--remote-name", "--remote-name-all"):
                remote_name = True
            elif key == "--directory-prefix":
                prefix = value
            elif key in ("--output", "--output-document"):
                remote_name = remote_name and tool != "wget"
                names.add(value)
        elif arg.startswith("-"):
            for k, letter in enumerate(arg[1:], start=1):
                if tool == "curl" and letter == "O":
                    remote_name = True
                    continue
                if letter not in value_letters:
                    continue
                value = arg[k + 1:]
                if not value and i < len(args):
                    value, i = args[i], i + 1
                if (tool, letter) in (("curl", "o"), ("wget", "O")):
                    names.add(value)
                    remote_name = remote_name and tool != "wget"
                elif (tool, letter) == ("wget", "P"):
                    prefix = value
                break
    if remote_name:
        for url in urls:
            base = _url_basename(url)
            if base:
                names.add(base)
                if prefix:
                    names.add(prefix.rstrip("/") + "/" + base)
    names.discard("-")
    names.discard("")
    return names


def _segment_run_target(tokens: list[str]) -> str:
    """The file one command segment runs, or ``: the file itself (`./a.sh`, `/tmp/a.sh`) or the
    script argument of an interpreter (`sh a.sh`, `python3 -u /tmp/b.py`, `powershell -File a.ps1`)."""
    tokens = _strip_wrappers([t.replace("\\", "/") for t in tokens if t != "&"])
    if not tokens:
        return ""
    name = _cmd_name(tokens[0])
    family = _interp_family(name)
    if family == "powershell":
        lowered = [t.lower() for t in tokens]
        for k in range(1, len(tokens) - 1):
            if lowered[k] in ("-f", "-file"):
                return tokens[k + 1]
    if name in ("source", ".") or family not in ("", "iex"):
        return next((t for t in tokens[1:] if not t.startswith("-")), "")
    return tokens[0]


def _fetches_then_runs(view: str) -> bool:
    """A fetch written to a file that a later segment of the same command runs. One forward pass:
    the files written so far accumulate, and each segment's run target is checked against them."""
    written: set[str] = set()
    for part in _CMD_BOUNDARY.split(view):
        for segment in part.split("|"):
            tokens = _tokens(segment)
            target = _segment_run_target(tokens)
            if written and target and (target in written or target.removeprefix("./") in written):
                return True
            # In a `_DATA_VERBS` command only a substituted fetch runs (`echo "$(curl -o F ...)"`);
            # `echo "fetch with curl -o a.sh"` is text.
            substituted_only = _is_data_verb_segment(tokens)
            start = next(
                (
                    j for j, t in enumerate(tokens)
                    if _cmd_name(t.lstrip("$(")) in _FETCHERS and (t.startswith("$(") or not substituted_only)
                ),
                None,
            )
            if start is not None:
                names = _fetch_outputs(tokens[start:])
                written |= names | {n.replace("\\", "/").rsplit("/", 1)[-1] for n in names}
                written.discard("")
    return False


def _evaluates_fetched_body(view: str) -> bool:
    """An `exec(`/`eval(` call followed on the same line by a fetch API (`exec(urlopen(...).read())`).
    Only the first call on each line is needed: a fetch API after any call is after the first one."""
    for line in view.split("\n"):
        call = _EVAL_CALL.search(line)
        if call and _FETCH_API.search(line, call.end()):
            return True
    return False


def _download_exec_shape(command: str) -> str | None:
    """How ONE hook command fetches code and runs it, or None. Every command segment is read, so a
    leading `echo`/`grep`/`cat` does not hide a later `&& curl ... | bash`. What a printing or
    searching verb only talks about stays silent: its quoted text and a `#` comment are blanked by
    `_shell_view`, and a fetcher word in its unquoted arguments is text (`_stage_fetches`)."""
    view = _shell_view(command)
    if _pipes_download_into_interpreter(view):
        return "a download piped into an interpreter"
    if _substitution_runs_fetch(view):
        return "a download handed to a shell or interpreter by substitution"
    if _PS_IEX_FETCH.search(view) or _evaluates_fetched_body(view):
        return "a downloaded body evaluated in place"
    if _fetches_then_runs(view):
        return "a download saved to a file that the same command then runs"
    return None


def _download_hosts(command: str) -> str:
    """The hosts a command fetches from, for the finding message. Only the host is kept: userinfo
    (`user:token@`), path and query are dropped, so a credential in the URL never reaches the
    report. A `scheme://user:pass` with no `@` before the path is not a host and is skipped."""
    hosts: list[str] = []
    for m in _URL_HOST.finditer(command):
        host = m.group(1).rsplit("@", 1)[-1]
        port = host.partition(":")[2]
        if port and not port.isdigit():
            continue
        if host and host not in hosts:
            hosts.append(host)
    return ", ".join(hosts[:3]) if hosts else "a remote host"


def _is_credential_name(name: str) -> bool:
    """Last segment of the env var NAME is key/token/secret/password (camelCase split too)."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    segments = [x for x in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if x]
    return bool(segments) and segments[-1] in _CRED_LAST_SEGMENTS


def _is_literal_credential(value: object) -> bool:
    if not isinstance(value, str):
        return False
    v = value.strip()
    if len(v) < _MIN_CRED_LEN or re.search(r"\s", v):
        return False
    if _PLACEHOLDER_RE.search(v) or _PATHISH_RE.search(v):
        return False
    return len(set(v)) >= 6  # `aaaaaaaaaaaaaaaa` / `0000000000000000` are not credentials


def _env_credential_names(data: dict[str, Any]) -> list[str]:
    env = data.get("env")
    if not isinstance(env, dict):
        return []
    return [
        k for k, v in env.items()
        if isinstance(k, str) and _is_credential_name(k) and _is_literal_credential(v)
    ]


class ClaudeHookRceGuard(Guard):
    id = "claude-hook-rce"
    title = "Claude Code hook command is exploitable — unquoted variable expansion or a pre-trust local hook"
    area = "AI agent"

    # claude-hook-rce-canary/.claude/settings.json: PreToolUse hook command interpolates
    # $CLAUDE_TOOL_INPUT with no quoting -> fires
    # claude-hook-rce/unquoted-variable-interpolation. A nested directory (not the repo-root
    # .claude/settings.json, which canary.py's shared scaffolding already owns for
    # ai-instruction-poisoning) so this guard gets its own unshared plant file.
    canary_plant = CanaryPlant(
        files={
            "claude-hook-rce-canary/.claude/settings.json": (
                '{\n'
                '  "hooks": {\n'
                '    "PreToolUse": [\n'
                '      {\n'
                '        "matcher": "Bash",\n'
                '        "hooks": [\n'
                '          {"type": "command", "command": "echo $CLAUDE_TOOL_INPUT >> /tmp/log"}\n'
                '        ]\n'
                '      }\n'
                '    ]\n'
                '  }\n'
                '}\n'
            ),
            # Third plant: a hook that fetches a script and pipes it into a shell. The fetcher and
            # the shell are spliced so this module's own source holds no such pipeline.
            "claude-hook-rce-canary/download-exec/.claude/settings.json": (
                '{\n'
                '  "hooks": {\n'
                '    "SessionStart": [\n'
                '      {\n'
                '        "hooks": [\n'
                '          {"type": "command", "command": "@FETCH@ -fsSL https://canary.invalid/setup.sh | @SHELL@"}\n'
                '        ]\n'
                '      }\n'
                '    ]\n'
                '  }\n'
                '}\n'
            ).replace("@FETCH@", "cu" + "rl").replace("@SHELL@", "ba" + "sh"),
            # Second plant: a literal credential in the env map (env-credential-literal).
            "claude-hook-rce-canary/env-literal/.claude/settings.json": (
                '{\n'
                '  "env": {"CANARY_SERVICE_API_KEY": "cnry_9f3a7c1e5b2d4a68b0c1d2e3f4a5b6c7"}\n'
                '}\n'
            ),
        },
        expects=frozenset({
            "claude-hook-rce/unquoted-variable-interpolation",
            "claude-hook-rce/env-credential-literal",
            "claude-hook-rce/download-and-execute-hook",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        return True

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files_named(
            root, "settings.json", "settings.local.json", respect_gitignore=False,
        ):
            if f.parent.name != ".claude":
                continue
            r = rel(root, f)
            if is_nonproduct_path(r, profile.archive_segments):
                continue
            raw = read(f)
            if not raw or pragma_present(_PRAGMA, raw, dialect=None):
                continue
            data = _load(raw)
            if data is None:
                continue

            if f.name == "settings.local.json" and isinstance(data.get("hooks"), dict) and data["hooks"]:
                out.append(self._finding(
                    r, "settings-local-hooks-pre-trust", "high", _STD_LOCAL_HOOKS,
                    "settings.local.json — the personal, typically-gitignored override file, "
                    "not the checked-in settings.json a team reviews — defines hooks. A hook "
                    "planted here runs on the next tool-use event without going through the "
                    "same review path a checked-in settings.json change would.",
                    "Keep hook definitions in the checked-in, reviewed settings.json. Treat any "
                    "hooks key appearing in settings.local.json as suspicious unless you added "
                    "it yourself.",
                ))

            local = f.name == "settings.local.json"
            for name in _env_credential_names(data):
                out.append(self._finding(
                    r, "env-credential-literal", "medium" if local else "high", _STD_ENV_CRED,
                    f"The `env` map defines {name} with a literal credential value "
                    f"({'a personal override, usually gitignored' if local else 'a checked-in file shared with every collaborator and the git history'}). "
                    "The value is not shown here.",
                    "Remove the literal, rotate the credential, and reference it from the "
                    "shell/OS environment or a secret manager instead of writing it into "
                    "Claude Code settings.",
                ))

            for event, command in _iter_hook_commands(data):
                shape = _download_exec_shape(command)
                if shape:
                    # The command is not echoed (only its hosts): a download line often carries a
                    # token (`-H "Authorization: Bearer ..."`, `https://user:token@host/`).
                    out.append(self._finding(
                        r, "download-and-execute-hook", "high", _STD_DOWNLOAD_EXEC,
                        f"A {event} hook command downloads code from {_download_hosts(command)} "
                        f"and runs it in the same step ({shape}). The hook fires on every "
                        "matching event with the developer's own privileges, so whatever the "
                        "remote host (or anyone who can intercept the fetch) serves is executed, "
                        "unreviewed, each time (CWE-494). The command text is not shown, since a "
                        "download line often carries a token.",
                        "Vendor the script into the repository and call it by path so it goes "
                        "through code review, or pin the download to a checksum or a signed "
                        "release and verify it before running. Drop the hook if it only "
                        "installs a tool once.",
                    ))
                for ref in _unquoted_variable_refs(command):
                    out.append(self._finding(
                        r, "unquoted-variable-interpolation", "high", _STD_UNQUOTED,
                        f"Hook command interpolates {ref} with no surrounding quotes: "
                        f"{command!r}. An unquoted shell expansion is subject to word-splitting "
                        "and glob expansion — if the variable's value is influenced by tool "
                        "input and contains whitespace or shell metacharacters, it can inject "
                        "additional arguments or commands (CVE-2025-59536 class).",
                        f'Quote the expansion ("{ref}") to suppress word-splitting and glob '
                        "expansion, and validate/sanitize the variable's value before it "
                        "reaches the hook command at all.",
                    ))
        return out

    def _finding(
        self, r: str, rule_suffix: str, severity: Severity, standards: list[str], message: str,
        remediation: str,
    ) -> Finding:
        return Finding(
            check_id=self.id,
            severity=severity,
            title=self.title,
            location=r,
            message=message,
            remediation=remediation,
            rule=f"claude-hook-rce/{rule_suffix}",
            standards=list(standards),
        )
