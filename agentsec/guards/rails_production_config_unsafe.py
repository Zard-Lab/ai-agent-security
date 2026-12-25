"""Guard: a Rails app's production config shows stack traces to visitors or loads cookies with Marshal.

    # config/environments/production.rb
    config.consider_all_requests_local = true

    # config/initializers/cookies_serializer.rb
    Rails.application.config.action_dispatch.cookies_serializer = :marshal

Two single-line Rails settings with no benign production reading, mined from Brakeman's
`CheckDetailedExceptions` and `CheckCookieSerialization`:

  * **`detailed-exceptions-in-production`** (MEDIUM): `config.consider_all_requests_local = true` in
    `config/environments/production.rb`. Every unhandled error renders the full debug page to any
    visitor: the stack trace, source lines around it, request parameters and the environment.
    Rails' Python counterpart is `DEBUG = True`.
  * **`marshal-cookie-serializer`** (HIGH): `cookies_serializer = :marshal` in an initializer or
    `config/application.rb`. Signed and encrypted cookies are then decoded with `Marshal.load`,
    so anyone who obtains `secret_key_base` (a leaked `.env`, a committed `secrets.yml`, a log)
    can mint a cookie that runs code on the server. `:json` and `:message_pack` cannot. (`:json`
    is the framework default only under `load_defaults 7.0`; before that it came from the
    generated initializer, so an app with no explicit setting and older defaults still uses
    Marshal, and this line-literal guard does not see it.) `:hybrid`, the upgrade setting, still
    reads old Marshal cookies but writes JSON. Brakeman flags it at medium confidence; this guard
    deliberately does not, because it is the documented migration state.

Only live code is read: a line in a `#` comment, a `=begin`/`=end` block or a heredoc body is not.

A code search found the first in 134 committed `production.rb` files and the second in 282 files,
nearly all of them the live config files (`config/environments/production.rb`,
`config/initializers/cookies_serializer.rb`).

**Suppress:** `# security: allow-rails-production-config` as a comment on the line or the line above.
"""
from __future__ import annotations

import bisect
import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .base import (
    CanaryPlant,
    Guard,
    is_nonproduct_path,
    iter_files,
    pragma_line_set,
    read,
    rel,
    strip_ruby_comments,
)

_PRAGMA = "security: allow-rails-production-config"
_LOCAL = re.compile(r"^[ \t]*config\.consider_all_requests_local[ \t]*=[ \t]*true\b")
_MARSHAL = re.compile(
    r"^[ \t]*(?:Rails\.application\.)?config\.action_dispatch\.cookies_serializer[ \t]*=[ \t]*:marshal\b",
)
# `<<~SQL`, `<<-EOS`, `<<"TEXT"`: the body up to the terminator line is a string, not code.
# `class <<self` (a singleton class) is not a heredoc: its body is code.
_HEREDOC_START = re.compile(r"""(?<!\bclass )(?<!\bclass)<<[~-]?(["'`]?)([A-Za-z_]\w*)\1""")


def _code_lines(text: str) -> list[str]:
    """The file's lines with comments (`#`, `=begin`/`=end`) and heredoc bodies blanked; the line
    count is unchanged, so an index is still a line number.

    A heredoc body is blanked only when every terminator its opening line names is found below it,
    in order. An opener whose terminator never comes (`arr <<b`, a `<<EOS` inside a string) is read
    as code, so a look-alike can never hide the real setting under it. Each terminator is found by
    a bisect over the line index, so a file of unterminated openers stays linear."""
    lines = strip_ruby_comments(text).splitlines()
    at: dict[str, list[int]] = {}
    for k, line in enumerate(lines):
        at.setdefault(line.strip(), []).append(k)
    out = list(lines)
    i = 0
    while i < len(lines):
        end = i
        for m in _HEREDOC_START.finditer(lines[i]):
            hits = at.get(m.group(2), [])
            nxt = bisect.bisect_right(hits, end)
            if nxt == len(hits):
                end = i  # unterminated: not a heredoc this guard can trust
                break
            end = hits[nxt]
        if end > i:
            out[i + 1:end + 1] = [""] * (end - i)
            i = end + 1
        else:
            i += 1
    return out


def _kind(r: str) -> str | None:
    p = "/" + r.replace("\\", "/")
    if p.endswith("/config/environments/production.rb"):
        return "production"
    if p.endswith("/config/application.rb") or "/config/initializers/" in p:
        return "app"
    return None


class RailsProductionConfigUnsafeGuard(Guard):
    id = "rails-production-config-unsafe"
    title = "Rails production config shows stack traces to visitors or loads cookies with Marshal"
    area = "Web setup"

    canary_plant = CanaryPlant(
        files={
            "config/initializers/cookies_serializer.rb": (
                "# Be sure to restart your server when you modify this file.\n"
                "Rails.application.config.action_dispatch.cookies_serializer = :marshal\n"
            ),
        },
        expects=frozenset({"rails-production-config-unsafe/marshal-cookie-serializer"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "ruby" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".rb",)):
            r = rel(root, f)
            kind = _kind(r)
            if kind is None or is_nonproduct_path(r, profile.archive_segments):
                continue
            text = read(f)
            pragmas = pragma_line_set(_PRAGMA, text, dialect="ruby")
            hits: list[tuple[int, str, Severity, str]] = []
            code = _code_lines(text)
            if kind == "production":
                for n in (i for i, ln in enumerate(code, 1) if _LOCAL.match(ln)):
                    hits.append((n, "detailed-exceptions-in-production", "medium",
                                 "`config.consider_all_requests_local = true` in the production environment "
                                 "renders Rails' full debug page to every visitor on an unhandled error: the "
                                 "stack trace, the source around it, request parameters and environment "
                                 "details."))
            for n in (i for i, ln in enumerate(code, 1) if _MARSHAL.match(ln)):
                hits.append((n, "marshal-cookie-serializer", "high",
                             "`cookies_serializer = :marshal` decodes signed and encrypted cookies with "
                             "`Marshal.load`, so anyone who obtains `secret_key_base` (a leaked `.env`, a "
                             "committed `secrets.yml`, a log line) can mint a cookie that runs code on the "
                             "server."))
            for line, slug, sev, msg in hits:
                if line in pragmas or line - 1 in pragmas:
                    continue
                out.append(self._finding(r, line, slug, sev, msg))
        return out

    def _finding(self, r: str, line: int, slug: str, sev: Severity, msg: str) -> Finding:
        fix = (
            "Set `config.consider_all_requests_local = false` in production and report errors to a "
            "tracker instead."
            if slug == "detailed-exceptions-in-production"
            else "Use `:json` (set it explicitly unless the app uses `load_defaults 7.0` or later). To migrate existing Marshal cookies, run "
                 "`:hybrid` for one session lifetime, then `:json`, and rotate `secret_key_base` if it "
                 "may have leaked."
        )
        return Finding(
            check_id=self.id,
            severity=sev,
            title=self.title,
            location=f"{r}:{line}",
            message=msg,
            remediation=fix + " Suppress a reviewed case with `# security: allow-rails-production-config`.",
            rule=f"rails-production-config-unsafe/{slug}",
            standards=["OWASP:A05", "CWE-489" if slug == "detailed-exceptions-in-production" else "CWE-502"],
        )
