"""Guard: a name read from a parsed manifest is joined into a path that is deleted, copied or written (§3a).

A skill / plugin / template archive carries a manifest (YAML frontmatter, `manifest.json`) whose
`name` field becomes a directory name: `final_dest = dest / skill_name` followed by
`shutil.rmtree(final_dest)` and `shutil.copytree(src, final_dest)`. The manifest comes from the archive,
so `name: ../../home/user/.ssh` deletes and overwrites a directory outside `dest`. Mined from the ag2
skill-installer advisory (GHSA-hf3x-42qp-4rq6); the fix validates the manifest metadata before the first
filesystem call. `zip-slip` style checks cover archive MEMBER names only; request-shaped path guards never
see a value that comes from a parsed file.

Fires HIGH, per function, when all of:

  * a value is read from a parsed manifest: `parse_frontmatter(...)`, `yaml.safe_load/load`,
    `json.load(s)`, `tomllib.load(s)` or a variable named `*_fm`/`frontmatter`/`manifest`, then taken by
    key or `.get()` with a name-like key (`name`, `id`, `slug`, `dir`, `path`, `filename`, `title`), plus
    names assigned from it (three passes);
  * that value is joined into a path (`base / name`, `os.path.join(base, name)`, `Path(base, name)`,
    `.joinpath(name)`), directly or through a variable;
  * the path reaches `shutil.rmtree/copytree/move/copy*`, `os.remove/rename/makedirs/...`,
    `open(p, "w"...)` or `.write_text/.write_bytes/.mkdir/.unlink/.rmdir/.rename` with no check before it.

A check is a call to `is_relative_to`, `relative_to`, `commonpath`, `fullmatch`, `secure_filename`, or a
function named `validate*/sanitize*/check*/secure*/safe*` earlier in the function; `Path(name).name` and
`os.path.basename(name)` strip the directory parts and are not tainted.

Suppress an audited case with `# security: allow-untrusted-manifest-name-path-join`.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from agentsec.astutil import safe_ast_parse
from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    is_nonproduct_path,
    iter_files,
    pragma_present,
    python_scan_dirs,
    read,
    rel,
)

_PRAGMA = "security: allow-untrusted-manifest-name-path-join"
_STANDARDS = ["OWASP:A01", "CWE-22", "CWE-73"]
_RULE = "untrusted-manifest-name-path-join/manifest-name-reaches-fs-sink"

_PARSE_CALLS = frozenset({
    "parse_frontmatter", "load_frontmatter", "safe_load", "load", "loads", "read_manifest", "load_manifest",
})
# `load`/`loads` are generic: only manifest-parsing when called on yaml/json/toml/tomllib.
_PARSE_MODULES = frozenset({"yaml", "json", "toml", "tomllib", "tomli", "frontmatter"})
_MANIFEST_VAR = re.compile(r"(?:^|_)(?:fm|frontmatter|front_matter|manifest|skill_meta)$", re.IGNORECASE)
# A generic `json.load`/`yaml.safe_load` result is a manifest unless it reads a fixed local config file.
# That is decided by where the file comes from (`_reads_fixed_local_config`), never by a suffix alone:
# a download or a caller-supplied path stays untrusted whatever its name ends with.
_ARCHIVE_FN = re.compile(r"install|extract|unpack|unzip|untar|import_|from_archive|from_zip", re.IGNORECASE)
_LOCAL_CONFIG_SUFFIXES = (".json", ".yaml", ".yml", ".toml")
_MANIFESTY_LITERAL = re.compile(r"manifest|plugin|skill|meta|frontmatter", re.IGNORECASE)
# Well-known project/tool config files: a build or tooling script reads these from the project it works
# on, so under a caller-supplied directory they still read as local config, unless the function extracts
# an archive first (then the file came out of the archive).
_PROJECT_CONFIGS = frozenset({
    "package.json", "tsconfig.json", "jsconfig.json", "pyproject.toml", "cargo.toml", "composer.json",
    "deno.json", "angular.json", "lerna.json", "nx.json", "turbo.json", "pnpm-workspace.yaml",
})
_EXTRACT_CALLS = frozenset({"extractall", "extract", "unpack_archive"})
_NETWORK_MODULES = frozenset({"requests", "httpx", "urllib", "urllib3", "aiohttp", "session", "client", "http"})
_PATH_HELPERS = frozenset({"os", "Path", "PurePath", "pathlib"})
_FIXED_ANCHOR = re.compile(r"__file__|[A-Z][A-Z0-9_]*")
_GENERIC_LOADS = frozenset({"load", "loads", "safe_load"})
_NAME_KEYS = frozenset({"name", "id", "slug", "dir", "directory", "path", "filename", "file", "title", "folder"})

_FS_FUNCS = frozenset({
    "rmtree", "copytree", "move", "copy", "copy2", "copyfile", "copyfileobj", "remove", "unlink", "rename",
    "replace", "makedirs", "mkdir", "rmdir", "removedirs",
})
_FS_MODULES = frozenset({"shutil", "os"})
_FS_METHODS = frozenset({"write_text", "write_bytes", "mkdir", "unlink", "rmdir", "rename", "replace", "touch"})
_CHECK_CALLS = frozenset({"is_relative_to", "relative_to", "commonpath", "fullmatch", "secure_filename", "isidentifier"})
_CHECK_NAME = re.compile(
    r"^(?:validate|sanitize|verify)\w*|^(?:check|assert|ensure)_(?:path|name|safe|within|inside|traversal|valid)\w*",
    re.IGNORECASE,
)


def _callee(node: ast.Call) -> tuple[str, str]:
    """(module-ish receiver name, function name)."""
    f = node.func
    if isinstance(f, ast.Name):
        return "", f.id
    if isinstance(f, ast.Attribute):
        recv = f.value
        return (recv.id if isinstance(recv, ast.Name) else ""), f.attr
    return "", ""


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _is_parse_call(node: ast.AST) -> bool:
    if isinstance(node, ast.Await):
        node = node.value
    if not isinstance(node, ast.Call):
        return False
    mod, fn = _callee(node)
    if fn not in _PARSE_CALLS:
        return False
    if fn in ("load", "loads", "safe_load"):
        return mod in _PARSE_MODULES
    return True


def _opened_path(node: ast.AST) -> ast.AST | None:
    """The path expression a parse call reads: `open(P)`, `Path(P)`, or the receiver of `.read_text()`."""
    for c in ast.walk(node):
        if not isinstance(c, ast.Call):
            continue
        _mod, fn = _callee(c)
        if fn in ("open", "Path") and isinstance(c.func, ast.Name) and c.args:
            return c.args[0]
        if fn in ("read_text", "read_bytes", "open") and isinstance(c.func, ast.Attribute):
            return c.func.value
    return None


def _reads_fixed_local_config(node: ast.AST, extracts: bool) -> bool:
    """The parse reads a fixed local config file, judged by the file's origin: never a download; a path
    built only from literals, `__file__` and UPPER_CASE module constants, with a config-file basename that
    is not manifest-like; or a well-known project config (`package.json`, `pyproject.toml`) under any
    directory, in a function that extracts no archive."""
    for c in ast.walk(node):
        if isinstance(c, ast.Call):
            mod, fn = _callee(c)
            if mod.lower() in _NETWORK_MODULES or fn == "urlopen":
                return False
    path = _opened_path(node)
    if path is None:
        return False
    lits = sorted(
        (c for c in ast.walk(path) if isinstance(c, ast.Constant) and isinstance(c.value, str)),
        key=lambda c: (c.lineno, c.col_offset),
    )
    if not lits:
        return False
    base = str(lits[-1].value).replace("\\", "/").rsplit("/", 1)[-1].lower()
    if not base.endswith(_LOCAL_CONFIG_SUFFIXES) or _MANIFESTY_LITERAL.search(base):
        return False
    roots = _names(path) - _PATH_HELPERS
    if all(_FIXED_ANCHOR.fullmatch(r) for r in roots):
        return True
    return base in _PROJECT_CONFIGS and not extracts


def _field_read(node: ast.AST, manifests: set[str]) -> bool:
    """`m["name"]` / `m.get("name")` / `str(m["name"])` on a manifest variable, with a name-like key."""
    for n in ast.walk(node):
        if isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) and n.value.id in manifests:
            key = n.slice
            if isinstance(key, ast.Constant) and key.value in _NAME_KEYS:
                return True
        if (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "get"
            and isinstance(n.func.value, ast.Name)
            and n.func.value.id in manifests
            and n.args
            and isinstance(n.args[0], ast.Constant)
            and n.args[0].value in _NAME_KEYS
        ):
            return True
    return False


def _strips_dirs(node: ast.AST) -> bool:
    """`Path(x).name`, `os.path.basename(x)`, `secure_filename(x)`: the directory parts are gone."""
    if isinstance(node, ast.Attribute) and node.attr == "name":
        return True
    if isinstance(node, ast.Call):
        _, fn = _callee(node)
        return fn in ("basename", "secure_filename")
    return False


def _tainted(node: ast.AST, tainted: set[str], manifests: set[str]) -> bool:
    if _strips_dirs(node):
        return False
    if isinstance(node, ast.Name):
        return node.id in tainted
    if _field_read(node, manifests):
        return True
    return any(_tainted(c, tainted, manifests) for c in ast.iter_child_nodes(node))


def _join_with_taint(node: ast.AST, tainted: set[str], manifests: set[str]) -> bool:
    """Does this expression build a path whose components include a tainted value?"""
    stack: list[ast.AST] = [node]
    while stack:
        n = stack.pop()
        if _strips_dirs(n):
            continue  # `Path(x).name` / basename(x): the directory parts are gone
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Div) and _tainted(n.right, tainted, manifests):
            return True
        if isinstance(n, ast.Call):
            _, fn = _callee(n)
            if fn in ("join", "joinpath", "Path", "PurePath") and any(
                _tainted(a, tainted, manifests) for a in n.args
            ):
                return True
        stack.extend(ast.iter_child_nodes(n))
    return False


class UntrustedManifestNamePathJoinGuard(Guard):
    id = "untrusted-manifest-name-path-join"
    title = "Manifest/frontmatter name joined into a path that is deleted, copied or written"
    area = "Files"

    canary_plant = CanaryPlant(
        files={
            "skill_installer_extract.py": (
                "import shutil\n"
                "\n"
                "\n"
                "def install_skill(dest, skill_content_dir, text):\n"
                "    skill_fm, _body = parse_frontmatter(text)\n"
                "    skill_name = str(skill_fm['name'])\n"
                "    final_dest = dest / skill_name\n"
                "    if final_dest.exists():\n"
                "        shutil.rmtree(final_dest)\n"
                "    shutil.copytree(skill_content_dir, final_dest)\n"
            ),
        },
        expects=frozenset({_RULE}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "python" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        seen: set[Path] = set()
        for d in python_scan_dirs(root, profile):
            for f in iter_files(d, (".py",)):
                if f in seen or is_nonproduct_path(rel(root, f), profile.archive_segments):
                    continue
                seen.add(f)
                out.extend(self._scan(root, f))
        return out

    def _scan(self, root: Path, f: Path) -> list[Finding]:
        text = read(f)
        if not any(h in text for h in ("frontmatter", "safe_load", "json.load", "tomllib", "manifest", "_fm")):
            return []
        if pragma_present(_PRAGMA, text, dialect="python"):
            return []
        tree = safe_ast_parse(text, filename=f)
        if tree is None:
            return []
        out: list[Finding] = []
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.extend(self._scan_fn(root, f, fn))
        return out

    def _scan_fn(self, root: Path, f: Path, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[Finding]:
        manifests: set[str] = {
            a.arg for a in [*fn.args.args, *fn.args.kwonlyargs] if _MANIFEST_VAR.search(a.arg)
        }
        assigns: list[tuple[set[str], ast.expr]] = []
        for n in ast.walk(fn):
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                assigns.append(({x.id for t in targets for x in ast.walk(t) if isinstance(x, ast.Name)}, n.value))
        archive_ctx = bool(_ARCHIVE_FN.search(fn.name))
        extracts = any(isinstance(c, ast.Call) and _callee(c)[1] in _EXTRACT_CALLS for c in ast.walk(fn))
        for names, v in assigns:
            if _is_parse_call(v):
                generic = isinstance(v, ast.Call) and _callee(v)[1] in _GENERIC_LOADS
                if not generic or archive_ctx or not _reads_fixed_local_config(v, extracts):
                    manifests |= names
                else:
                    manifests |= {x for x in names if _MANIFEST_VAR.search(x)}
            else:
                manifests |= {x for x in names if _MANIFEST_VAR.search(x)}
        if not manifests:
            return []
        tainted: set[str] = set()
        joined: set[str] = set()
        for _ in range(4):
            for names, v in assigns:
                if _field_read(v, manifests) or (_names(v) & tainted and not _strips_dirs(v)):
                    tainted |= names
                if _join_with_taint(v, tainted, manifests) or (_names(v) & joined):
                    joined |= names

        checks: list[int] = []
        for n in ast.walk(fn):
            if isinstance(n, ast.Call):
                _, name = _callee(n)
                if name in _CHECK_CALLS or _CHECK_NAME.match(name):
                    checks.append(n.lineno)
        first_check = min(checks) if checks else None

        out: list[Finding] = []
        for n in ast.walk(fn):
            if not isinstance(n, ast.Call):
                continue
            mod, name = _callee(n)
            sink = False
            if mod in _FS_MODULES and name in _FS_FUNCS:
                sink = any(self._path_reaches(a, tainted, joined, manifests) for a in n.args)
            elif name == "open" and mod == "":
                mode = n.args[1] if len(n.args) > 1 else None
                writing = isinstance(mode, ast.Constant) and isinstance(mode.value, str) and any(c in mode.value for c in "wax+")
                sink = writing and bool(n.args) and self._path_reaches(n.args[0], tainted, joined, manifests)
            elif name in _FS_METHODS and isinstance(n.func, ast.Attribute):
                sink = self._path_reaches(n.func.value, tainted, joined, manifests)
            if not sink:
                continue
            if first_check is not None and first_check < n.lineno:
                continue
            out.append(Finding(
                check_id=self.id,
                severity="high",
                title=self.title,
                location=f"{rel(root, f)}:{n.lineno}",
                message=(
                    "A value read from a parsed manifest or frontmatter (for example a skill `name`) is "
                    "joined into a path that is then deleted, copied or written. The manifest comes from "
                    "the archive or file being installed, so `../` segments or an absolute path in that "
                    "field act outside the intended destination directory."
                ),
                remediation=(
                    "Validate the field before it is used as a path: `re.fullmatch(r\"[a-z0-9][a-z0-9_-]*\", "
                    "name)`, or resolve the joined path and require `is_relative_to(dest.resolve())`. "
                    "Suppress an audited case with `# security: allow-untrusted-manifest-name-path-join`."
                ),
                rule=_RULE,
                standards=list(_STANDARDS),
            ))
            break  # one finding per function: the first unchecked sink
        return out

    @staticmethod
    def _path_reaches(node: ast.AST, tainted: set[str], joined: set[str], manifests: set[str]) -> bool:
        if isinstance(node, ast.Name):
            return node.id in joined
        return _join_with_taint(node, tainted, manifests) or bool(_names(node) & joined)
