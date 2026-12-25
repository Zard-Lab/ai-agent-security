"""Guard: committed Firebase security rules let anyone read or write the database or bucket.

    // firestore.rules
    service cloud.firestore {
      match /databases/{database}/documents {
        match /{document=**} {
          allow read, write: if true;
        }
      }
    }

The Firebase client SDK talks to Firestore, the Realtime Database and Cloud Storage straight from
the browser, so the security rules are the only access control there is: the Supabase-RLS
equivalent for Firebase apps. A rule that grants `true` (or names no condition at all) lets anyone
with the project's public config, which ships in every client bundle, read or write that data. The
console's "test mode" rule, `request.time < timestamp.date(...)`, does the same until its date.
Mined from Tasomei/canship's `firebase/open-rules` and `firebase/test-mode-rules`; in a code-search
sample of 118 committed rule files, 18 opened writes on the whole database and 32 shipped the
test-mode rule.

Rules (Firestore and Storage `.rules` files, Realtime Database `*.rules.json`):

  * **`whole-database-open-write`** (CRITICAL): a write (`write`, `create`, `update`, `delete`)
    granted to everyone on the root recursive match (`/{document=**}`, `/{allPaths=**}`), or
    `".write": true` at the Realtime Database root.
  * **`whole-database-open-read`** (HIGH): the same for reads.
  * **`test-mode-rules`** (HIGH): a grant whose whole condition is `request.time <
    timestamp.date(...)`: open to everyone until that date, then closed to everyone.
  * **`whole-database-any-user-write`** (HIGH): a write on the root recursive match whose whole
    condition is `request.auth != null` (or `request.auth.uid != null`): any signed-in user, and
    with anonymous sign-in enabled any visitor, can overwrite or delete every document. Mined from
    vencentgreat-cmyk/safecode-auditor's FIRE002.
  * **`collection-open-write`** (HIGH): `update`, `delete` or `write` granted to everyone on a
    single path, or `".write": true` on a nested Realtime Database node: anyone can overwrite or
    wipe that data.

Not flagged: an open read of one collection (a public catalog), and an open `create` alone (a
public submission form), because both are common on purpose.

**Suppress:** `// security: allow-firebase-security-rules` as a comment on the rule's line or the
line above it.
"""
from __future__ import annotations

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
    strip_js_comments,
)

_PRAGMA = "security: allow-firebase-security-rules"
_STANDARDS = ["OWASP:A01", "CWE-284", "CWE-732"]

_SERVICE = re.compile(r"\bservice\s+(?:cloud\.firestore|firebase\.storage)\b")
_MATCH = re.compile(r"match\s+(\S+)\s*\{")
_ALLOW = re.compile(r"allow\s+([a-z][a-z,\s]*?)\s*(:|;)")
_TRUE = re.compile(r"^\(*\s*true\s*\)*$")
_TEST_MODE = re.compile(
    r"^\(*\s*request\.time\s*<\s*timestamp\.date\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})\s*\)\s*\)*$"
)
_AUTH_ONLY = re.compile(r"^\(*\s*request\.auth(?:\.uid)?\s*!=\s*null\s*\)*$")
_ROOT_RECURSIVE = re.compile(r"^/\{[A-Za-z_][A-Za-z0-9_]*=\*\*\}$")
# The service root, as its own `match` or as the prefix of a longer one (`/databases/{d}/documents/{x=**}`).
_SERVICE_PREFIX = re.compile(r"^/(?:databases/[^/]+/documents|b/[^/]+/o)(?=/|$)")
_WRITE_OPS = frozenset({"write", "create", "update", "delete"})
_TAMPER_OPS = frozenset({"write", "update", "delete"})
_READ_OPS = frozenset({"read", "get", "list"})
_RTDB_GRANT = re.compile(r'"\.(read|write)"\s*:\s*(?:true|"\s*true\s*")(?=\s*[,}])')
# `".write": "auth != null"`: any signed-in user, the RTDB form of Firestore's `request.auth != null`.
_RTDB_AUTH_WRITE = re.compile(r'"\.write"\s*:\s*"\s*\(*\s*auth\s*!==?\s*null\s*\)*\s*"(?=\s*[,}])')


def _is_word_start(src: str, i: int) -> bool:
    return i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_.")


def _parse_rules(view: str) -> list[tuple[list[str], list[str], str, int]]:
    """(enclosing match paths, operations, condition, line) for every `allow` in a rules file.

    `view` has comments blanked (same length, same line breaks) so offsets map to lines. An
    `allow ops;` with no condition grants unconditionally and comes back with condition `""`.
    """
    stack: list[tuple[str, int]] = []
    out: list[tuple[list[str], list[str], str, int]] = []
    depth, i, n = 0, 0, len(view)
    while i < n:
        c = view[i]
        if c in "\"'":
            j = i + 1
            while j < n and view[j] != c:
                j += 2 if view[j] == "\\" else 1
            i = j + 1
            continue
        if c == "m" and _is_word_start(view, i) and (m := _MATCH.match(view, i)):
            depth += 1
            stack.append((m.group(1), depth))
            i = m.end()
            continue
        if c == "a" and _is_word_start(view, i) and (a := _ALLOW.match(view, i)):
            ops = [o.strip() for o in a.group(1).split(",") if o.strip()]
            if a.group(2) == ";":
                cond, end = "", a.end()
            else:
                semi = view.find(";", a.end())
                semi = n if semi < 0 else semi
                body = view[a.end():semi].strip()
                cond = " ".join(body.removeprefix("if").split()) if body.startswith("if") else body
                end = semi + 1
            out.append(([p for p, _ in stack], ops, cond, view.count("\n", 0, i) + 1))
            i = end
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            if stack and stack[-1][1] == depth:
                stack.pop()
            depth -= 1
        i += 1
    return out


def _inner(paths: list[str]) -> list[str]:
    """The match paths under the service root (`/databases/{database}/documents`, `/b/{bucket}/o`)."""
    if not paths:
        return paths
    m = _SERVICE_PREFIX.match(paths[0])
    if m is None:
        return paths
    rest = paths[0][m.end():]
    return ([rest] if rest else []) + paths[1:]


def _rtdb_grants(view: str) -> list[tuple[str, bool, int]]:
    """(operation, at the root?, line) for every `".read"`/`".write"` granted `true`, and every
    `".write"` granted to any signed-in user (operation `"auth-write"`)."""
    depth_at: dict[int, int] = {}
    matches = [(m.start(), m.group(1)) for m in _RTDB_GRANT.finditer(view)]
    matches += [(m.start(), "auth-write") for m in _RTDB_AUTH_WRITE.finditer(view)]
    starts = {pos for pos, _ in matches}
    if not starts:
        return []
    depth, i, n = 0, 0, len(view)
    while i < n:
        c = view[i]
        if i in starts:
            depth_at[i] = depth
        if c == '"':
            j = i + 1
            while j < n and view[j] != '"':
                j += 2 if view[j] == "\\" else 1
            i = j + 1
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        i += 1
    out: list[tuple[str, bool, int]] = []
    for pos, op in sorted(matches):
        out.append((op, depth_at.get(pos, 0) <= 2, view.count("\n", 0, pos) + 1))
    return out


class FirebaseSecurityRulesOpenGuard(Guard):
    id = "firebase-security-rules-open"
    title = "Firebase security rules let anyone read or write the data"
    area = "Database"
    attack_stage = "exposure"

    canary_plant = CanaryPlant(
        files={
            "firestore.rules": (
                "rules_version = '2';\n"
                "service cloud.firestore {\n"
                "  match /databases/{database}/documents {\n"
                "    match /{document=**} {\n"
                "      allow read, write: if true;\n"
                "    }\n"
                "  }\n"
                "}\n"
            ),
        },
        expects=frozenset({"firebase-security-rules-open/whole-database-open-write"}),
    )

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        return True  # a file-presence check: silent in a repo with no Firebase rules file

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".rules", ".json")):
            r = rel(root, f)
            name = f.name.lower()
            if name.endswith(".json") and not name.endswith(".rules.json"):
                continue
            if is_nonproduct_path(r, profile.archive_segments):
                continue
            text = read(f)
            view = strip_js_comments(text)  # comments blanked, layout kept
            pragmas = pragma_line_set(_PRAGMA, text, dialect="js")
            if name.endswith(".json"):
                issues = self._rtdb(view)
            elif _SERVICE.search(view):
                issues = self._rules(view, "Storage" if "firebase.storage" in view else "Firestore")
            else:
                continue
            for line, slug, sev, msg in issues:
                if line in pragmas or line - 1 in pragmas:
                    continue
                out.append(self._finding(r, line, slug, sev, msg))
        return out

    def _rules(self, view: str, kind: str) -> list[tuple[int, str, Severity, str]]:
        issues: list[tuple[int, str, Severity, str]] = []
        for paths, ops, cond, line in _parse_rules(view):
            opset = set(ops)
            test = _TEST_MODE.match(cond)
            inner = _inner(paths)
            whole = len(inner) == 1 and bool(_ROOT_RECURSIVE.match(inner[0]))
            where = "the whole database" if kind == "Firestore" else "the whole bucket"
            granted = ", ".join(ops)
            if whole and opset & _WRITE_OPS and _AUTH_ONLY.match(cond):
                issues.append((line, "whole-database-any-user-write", "high",
                               f"`allow {granted}: if {cond}` on `{inner[0]}` only checks that the caller is "
                               f"signed in, so any user can overwrite or delete {where}, everyone else's "
                               "data included (with anonymous sign-in enabled, any visitor)."))
                continue
            if not (cond == "" or _TRUE.match(cond) or test):
                continue
            if test:
                date = f"{test.group(1)}-{int(test.group(2)):02d}-{int(test.group(3)):02d}"
                issues.append((line, "test-mode-rules", "high",
                               f"The {kind} rule `allow {granted}: if request.time < timestamp.date(...)` is the "
                               f"console's test-mode rule: anyone can {granted} "
                               f"{where if whole else 'this path'} until {date}, and nobody can after it."))
            elif whole and opset & _WRITE_OPS:
                issues.append((line, "whole-database-open-write", "critical",
                               f"`allow {granted}` with no real condition on `{inner[0]}` lets anyone, signed in "
                               f"or not, {granted} {where}: read every user's data, overwrite it or delete it."))
            elif whole and opset & _READ_OPS:
                issues.append((line, "whole-database-open-read", "high",
                               f"`allow {granted}` with no real condition on `{inner[0]}` makes {where} "
                               "readable by anyone with the project's public config."))
            elif opset & _TAMPER_OPS:
                path = "/".join(p.strip("/") for p in inner) or "/"
                issues.append((line, "collection-open-write", "high",
                               f"`allow {granted}` with no real condition on `/{path}` lets anyone overwrite "
                               "or delete the data there, not only add to it."))
        return issues

    def _rtdb(self, view: str) -> list[tuple[int, str, Severity, str]]:
        if not re.match(r'\s*\{\s*"rules"\s*:', view):
            return []
        issues: list[tuple[int, str, Severity, str]] = []
        for op, at_root, line in _rtdb_grants(view):
            if op == "auth-write":
                if at_root:
                    issues.append((line, "whole-database-any-user-write", "high",
                                   "`\".write\": \"auth != null\"` at the root lets any signed-in user (any "
                                   "visitor, with anonymous sign-in) overwrite or delete the whole Realtime "
                                   "Database, everyone else's data included."))
            elif op == "write":
                issues.append((line, "whole-database-open-write" if at_root else "collection-open-write",
                               "critical" if at_root else "high",
                               f"`\".write\": true` {'at the root' if at_root else 'on this node'} lets anyone "
                               f"overwrite or delete {'the whole Realtime Database' if at_root else 'everything under it'} "
                               "(rules cascade, so no deeper rule can take it back)."))
            elif at_root:
                issues.append((line, "whole-database-open-read", "high",
                               "`\".read\": true` at the root makes the whole Realtime Database readable by "
                               "anyone with the project's public config."))
        return issues

    def _finding(self, r: str, line: int, slug: str, sev: Severity, msg: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity=sev,
            title=self.title,
            location=f"{r}:{line}",
            message=msg + " The client SDK reaches the data straight from the browser, so these rules "
                          "are the only access control in front of it.",
            remediation=(
                "Require sign-in and ownership, e.g. `allow read, write: if request.auth != null && "
                "request.auth.uid == userId;` under `match /users/{userId}`, and grant public reads "
                "collection by collection. Test with the Firebase emulator before deploying. If the "
                "rules have been open for a while, assume the data was already copied. Suppress a "
                "reviewed case with `// security: allow-firebase-security-rules` on the line."
            ),
            rule=f"firebase-security-rules-open/{slug}",
            standards=list(_STANDARDS),
        )
