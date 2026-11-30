---
type: Guard
title: "untrusted-manifest-name-path-join"
description: "Manifest or frontmatter name joined into a path that is deleted, copied or written."
timestamp: "2026-11-21T00:00:00Z"
guard_id: "untrusted-manifest-name-path-join"
checklist_section: ["3a"]
standards: ["OWASP:A01", "CWE-22", "CWE-73"]
---

# Manifest or frontmatter name joined into a path that is deleted, copied or written

_Author — 2026-11-21_

---

## The threat

**CWE-22 / CWE-73, OWASP:A01.** A skill, plugin or template archive carries a manifest whose `name` becomes a
directory name: `final_dest = dest / skill_name`, then `shutil.rmtree(final_dest)` and
`shutil.copytree(src, final_dest)`. The manifest comes from the archive being installed, so
`name: ../../home/user/.ssh` deletes and overwrites a directory outside `dest`. **Who reaches it:** anyone who
can supply an archive or manifest to the installer. Mined from GHSA-hf3x-42qp-4rq6, fixed by validating the
manifest metadata before the first filesystem call.

Zip-slip checks cover archive member names only, and request-shaped path guards never see a value read from a
parsed file.

## Detection design

1. **`applies()`** — python.
2. **Per function (AST).** Manifest variables: results of `parse_frontmatter(...)`, `yaml.safe_load/load`,
   `json.load(s)`, `tomllib.load(s)`, or names ending `_fm`, `frontmatter`, `manifest`. A value is read from one
   by key or `.get()` with a name-like key (`name`, `id`, `slug`, `dir`, `path`, `filename`, `file`, `title`,
   `folder`). A generic `json.load(s)`/`yaml.safe_load` result counts as a manifest unless it reads a fixed local config
   file, judged by where the file comes from: a path built only from literals, `__file__` and UPPER_CASE module
   constants, with a non-manifest config basename; or a well-known project config (`package.json`,
   `tsconfig.json`, `pyproject.toml`, ...) under any directory, in a function that extracts no archive
   (`extractall`, `extract`, `unpack_archive`) and is not install/extract-named. A download, a caller-supplied
   path to any other file (`open(pdir + '/data.json')`), and `manifest.json`-style names stay untrusted.
   Known limit: `package.json` read from a caller-supplied directory stays silent, since it cannot be told
   apart from a build script reading its own project. Taint then follows assignments
   (four passes).
3. **Join.** `base / x`, `os.path.join(base, x)`, `Path(base, x)`, `.joinpath(x)` with a tainted component, directly
   or through a variable. `Path(x).name` and `os.path.basename(x)` strip directories and clear the taint.
4. **Sink.** `shutil.rmtree/copytree/move/copy*`, `os.remove/rename/makedirs/...`, `open(p, "w"...)`, and
   `.write_text/.write_bytes/.mkdir/.unlink/.rmdir/.rename/.touch` on the joined path.
5. **Suppressed** by an earlier call to `is_relative_to`, `relative_to`, `commonpath`, `fullmatch`,
   `secure_filename`, `isidentifier` or a `validate*/sanitize*/verify*/check_path|name|...` function in the
   same function, or by `# security: allow-untrusted-manifest-name-path-join`.
6. **Severity / rule / standards** — HIGH, `untrusted-manifest-name-path-join/manifest-name-reaches-fs-sink`,
   `["OWASP:A01", "CWE-22", "CWE-73"]`. One finding per function.

## When NOT to flag

- A name validated (`re.fullmatch`, `is_relative_to`, a `validate_*` call) before the sink.
- Non-name config keys such as `output_format`.
- A basename or `Path(x).name` of the field.

## Tests

| Test | What it checks |
|---|---|
| `test_frontmatter_name_joined_then_rmtree_copytree_fires` | Planted: the skill-installer shape (**verified_by**). |
| `test_json_manifest_os_path_join_open_write_and_inline_move_fire` | Bypass: `os.path.join` plus `open(..., "w")`, and an inline join in `shutil.move`. |
| `test_validated_name_is_silent` | FP-bait: `re.fullmatch` and `validate_skill_metadata` before the sink. |
| `test_basename_and_non_name_keys_are_silent` | FP-bait: `Path(x).name`, a non-name key. |
| `test_pragma_silences` | Pragma. |

## Known bypasses

- Taint is per function: a name returned from a helper that reads the manifest is not followed.
- Any earlier validator-named call silences the function, even one unrelated to the name.
- Manifest field names outside the name-like key list are not considered.

## What this guard does NOT prove

A silent guard does not prove path handling is safe, only that no manifest name-like field reaches a destructive
or writing sink through a path join without a check before it.

# Citations

[1] agentsec checklist item `3a-decompression-bomb-zip-slip` (§3a)
[2] OWASP:A01
