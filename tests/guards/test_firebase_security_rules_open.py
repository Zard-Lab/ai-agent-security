from __future__ import annotations

import pytest

from agentsec.guards.firebase_security_rules_open import FirebaseSecurityRulesOpenGuard
from tests.guards._common import *  # noqa: F401,F403

_R = "firebase-security-rules-open/"


def _fs(body: str, service: str = "cloud.firestore", root: str = "/databases/{database}/documents") -> str:
    return f"rules_version = '2';\nservice {service} {{\n  match {root} {{\n{body}\n  }}\n}}\n"


def _run(tmp_path: Path, text: str, name: str = "firestore.rules") -> list[Finding]:
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return FirebaseSecurityRulesOpenGuard().run(tmp_path, mkprofile(tmp_path, features=set()))


def _rules(out: list[Finding]) -> list[str]:
    return [f.rule.removeprefix(_R) for f in out]


def test_whole_database_open_write_is_critical(tmp_path: Path) -> None:
    out = _run(tmp_path, _fs("    match /{document=**} {\n      allow read, write: if true;\n    }"))
    assert _rules(out) == ["whole-database-open-write"] and out[0].severity == "critical"
    assert out[0].location.replace("\\", "/") == "firestore.rules:5"


@pytest.mark.parametrize("allow", [
    "allow read, write;",                     # no condition at all grants unconditionally
    "allow write: if (true);",
    "allow create, update, delete: if true;",
])
def test_whole_database_open_write_shapes(tmp_path: Path, allow: str) -> None:
    out = _run(tmp_path, _fs(f"    match /{{document=**}} {{\n      {allow}\n    }}"))
    assert _rules(out) == ["whole-database-open-write"]


def test_storage_whole_bucket_open_read_is_high(tmp_path: Path) -> None:
    text = _fs("    match /{allPaths=**} {\n      allow read: if true;\n    }", "firebase.storage", "/b/{bucket}/o")
    out = _run(tmp_path, text, "storage.rules")
    assert _rules(out) == ["whole-database-open-read"] and out[0].severity == "high"
    assert "bucket" in out[0].message


def test_test_mode_rule_is_high_and_names_the_date(tmp_path: Path) -> None:
    body = "    match /{document=**} {\n      allow read, write: if\n          request.time < timestamp.date(2020, 9, 12);\n    }"
    out = _run(tmp_path, _fs(body))
    assert _rules(out) == ["test-mode-rules"] and "2020-09-12" in out[0].message


@pytest.mark.parametrize("allow", ["allow read, write: if true;", "allow update: if true;", "allow delete;"])
def test_collection_open_write_is_high(tmp_path: Path, allow: str) -> None:
    out = _run(tmp_path, _fs(f"    match /receipts/{{file}} {{\n      {allow}\n    }}"))
    assert _rules(out) == ["collection-open-write"] and "/receipts/{file}" in out[0].message


@pytest.mark.parametrize("body", [
    # FP-bait: a public read of one collection, an open create (a public form), real conditions,
    # a nested recursive match under one collection, and the open rule only in a comment.
    "    match /posts/{postId} {\n      allow read: if true;\n    }",
    "    match /products/{allPaths=**} {\n      allow read: if true;\n    }",
    "    match /contact/{id} {\n      allow create: if true;\n    }",
    "    match /users/{userId} {\n      allow read, write: if request.auth != null && request.auth.uid == userId;\n    }",
    "    match /{document=**} {\n      allow read: if request.auth != null;\n    }",
    "    match /users/{userId} {\n      allow read: if request.auth.uid != null;\n    }",
    "    match /{document=**} {\n      allow read, write: if false;\n    }",
    "    // match /{document=**} { allow read, write: if true; }\n    match /a/{b} {\n      allow read: if true;\n    }",
    "    /* allow read, write: if true; */\n    match /a/{b} {\n      allow get: if true;\n    }",
    "    match /{document=**} {\n      allow read, write: if request.time < timestamp.date(2020, 1, 1) && request.auth != null;\n    }",
])
def test_scoped_or_conditional_rules_are_silent(tmp_path: Path, body: str) -> None:
    assert _run(tmp_path, _fs(body)) == []


def test_a_rule_in_a_string_or_unrelated_file_is_not_read(tmp_path: Path) -> None:
    assert _run(tmp_path, "allow read, write: if true;\n", "notes.rules") == []
    assert _run(tmp_path, _fs("    match /{document=**} {\n      allow write: if true;\n    }"), "firestore.rules.txt") == []


def test_example_paths_are_not_reported(tmp_path: Path) -> None:
    out = _run(tmp_path, _fs("    match /{document=**} {\n      allow write: if true;\n    }"), "examples/demo/firestore.rules")
    assert out == []


# -- Realtime Database (database.rules.json) ---------------------------------------------

def test_rtdb_root_open_write_is_critical(tmp_path: Path) -> None:
    out = _run(tmp_path, '{\n  "rules": {\n    ".read": true,\n    ".write": true\n  }\n}\n', "database.rules.json")
    assert sorted(_rules(out)) == ["whole-database-open-read", "whole-database-open-write"]
    assert {f.severity for f in out} == {"critical", "high"}
    assert {f.location.replace("\\", "/") for f in out} == {"database.rules.json:3", "database.rules.json:4"}


def test_rtdb_nested_open_write_is_high_and_nested_read_is_silent(tmp_path: Path) -> None:
    text = (
        '{\n  // comments are allowed in RTDB rules\n  "rules": {\n    "public": {\n      ".read": true\n    },\n'
        '    "board": {\n      ".write": "true"\n    },\n    "users": {\n      "$uid": {\n'
        '        ".write": "auth != null && auth.uid === $uid"\n      }\n    }\n  }\n}\n'
    )
    out = _run(tmp_path, text, "database.rules.json")
    assert _rules(out) == ["collection-open-write"] and out[0].location.endswith(":8")


def test_rtdb_auth_rules_and_other_json_are_silent(tmp_path: Path) -> None:
    safe = '{\n  "rules": {\n    ".read": "auth != null",\n    ".write": false\n  }\n}\n'
    assert _run(tmp_path, safe, "database.rules.json") == []
    assert _run(tmp_path, '{"rules": {".write": true}}\n', "package.json") == []
    assert _run(tmp_path, '{"config": {".write": true}}\n', "custom.rules.json") == []


def test_pragma_on_the_line_or_above(tmp_path: Path) -> None:
    same = _fs("    match /{document=**} {\n      allow read, write: if true;  // security: allow-firebase-security-rules\n    }")
    above = _fs(
        "    match /{document=**} {\n      // security: allow-firebase-security-rules (emulator only)\n"
        "      allow read, write: if true;\n    }"
    )
    assert _run(tmp_path, same) == []
    assert _run(tmp_path, above, "other/firestore.rules") == []


def test_pragma_on_another_rule_does_not_silence_this_one(tmp_path: Path) -> None:
    body = (
        "    match /a/{b} {\n      // security: allow-firebase-security-rules\n      allow write: if true;\n    }\n"
        "    match /{document=**} {\n      allow read, write: if true;\n    }"
    )
    assert _rules(_run(tmp_path, _fs(body))) == ["whole-database-open-write"]


def test_pragma_quoted_in_a_string_does_not_suppress(tmp_path: Path) -> None:
    # The pragma counts only as a comment: a rules-language string holding the phrase, on the line
    # above, is code. (tests/test_pragma_anchoring.py has no placement for `.rules` files.)
    body = (
        '    function note() { return "security: allow-firebase-security-rules"; }\n'
        "    match /{document=**} {\n"
        '      allow read, write: if true; allow get: if "security: allow-firebase-security-rules" == "";\n'
        "    }"
    )
    assert "whole-database-open-write" in _rules(_run(tmp_path, _fs(body)))


@pytest.mark.parametrize("cond", ["request.auth != null", "request.auth.uid != null", "(request.auth != null)"])
def test_whole_database_write_for_any_signed_in_user_is_high(tmp_path: Path, cond: str) -> None:
    out = _run(tmp_path, _fs(f"    match /{{document=**}} {{\n      allow write: if {cond};\n      allow read: if true;\n    }}"))
    assert sorted(_rules(out)) == ["whole-database-any-user-write", "whole-database-open-read"]


@pytest.mark.parametrize("body", [
    # FP-bait: the same check scoped to one collection, or with an ownership comparison.
    "    match /posts/{postId} {\n      allow write: if request.auth != null;\n    }",
    "    match /{document=**} {\n      allow write: if request.auth != null && request.auth.uid == resource.data.owner;\n    }",
])
def test_signed_in_write_scoped_or_owned_is_silent(tmp_path: Path, body: str) -> None:
    assert _run(tmp_path, _fs(body)) == []


# -- single-block service root, multi-line allow, escaped strings, RTDB any-user ------------------

def _fs1(match: str, allow: str, service: str = "cloud.firestore") -> str:
    return f"rules_version = '2';\nservice {service} {{\n  match {match} {{\n    {allow}\n  }}\n}}\n"


@pytest.mark.parametrize(("match", "allow", "service", "rule"), [
    ("/databases/{database}/documents/{document=**}", "allow read, write: if true;", "cloud.firestore",
     "whole-database-open-write"),
    ("/databases/{database}/documents/{document=**}", "allow read: if true;", "cloud.firestore",
     "whole-database-open-read"),
    ("/databases/{database}/documents/{document=**}", "allow write: if request.auth != null;", "cloud.firestore",
     "whole-database-any-user-write"),
    ("/b/{bucket}/o/{allPaths=**}", "allow read: if true;", "firebase.storage", "whole-database-open-read"),
])
def test_a_single_block_service_root_match_is_the_whole_database(
    tmp_path: Path, match: str, allow: str, service: str, rule: str
) -> None:
    name = "storage.rules" if "storage" in service else "firestore.rules"
    assert _rules(_run(tmp_path, _fs1(match, allow, service), name)) == [rule]


def test_a_single_block_path_under_one_collection_is_not_the_whole_database(tmp_path: Path) -> None:
    text = _fs1("/databases/{database}/documents/posts/{postId}", "allow read: if true;")
    assert _run(tmp_path, text) == []


def test_an_allow_split_over_lines_is_read(tmp_path: Path) -> None:
    body = "    match /{document=**} {\n      allow read,\n        write: if true;\n    }"
    assert _rules(_run(tmp_path, _fs(body))) == ["whole-database-open-write"]


def test_an_escaped_quote_in_a_string_does_not_hide_the_next_rule(tmp_path: Path) -> None:
    # `"\" {"` is ONE string. Read without the escape, it closes at the escaped quote, leaving a
    # stray `{` outside it and an opening quote that swallows the rule below.
    body = (
        '    function msg() { return "\\" {"; }\n'
        "    match /{document=**} {\n      allow write: if true;\n    }"
    )
    assert _rules(_run(tmp_path, _fs(body))) == ["whole-database-open-write"]


def test_an_escaped_quote_in_an_rtdb_string_keeps_the_root_grant_at_the_root(tmp_path: Path) -> None:
    # `"a \"{\" b"` is ONE JSON string. Read without the escapes, it closes at the first escaped
    # quote, leaving a stray `{` outside any string (the next quote pair balances), so the root
    # `.write` reads one level deeper than it is.
    text = '{\n  "rules": {\n    "note": "a \\"{\\" b",\n    ".write": true\n  }\n}\n'
    assert _rules(_run(tmp_path, text, "database.rules.json")) == ["whole-database-open-write"]


def test_rtdb_root_write_for_any_signed_in_user_is_high(tmp_path: Path) -> None:
    out = _run(tmp_path, '{\n  "rules": {\n    ".write": "auth != null"\n  }\n}\n', "database.rules.json")
    assert _rules(out) == ["whole-database-any-user-write"] and out[0].severity == "high"


def test_rtdb_nested_or_owner_checked_auth_write_is_silent(tmp_path: Path) -> None:
    text = (
        '{\n  "rules": {\n    "board": {\n      ".write": "auth != null"\n    },\n'
        '    ".write": "auth != null && auth.uid === \'admin\'"\n  }\n}\n'
    )
    assert _run(tmp_path, text, "database.rules.json") == []


def test_a_repo_with_no_rules_file_has_no_findings(tmp_path: Path) -> None:
    (tmp_path / "firebase.json").write_text('{"hosting": {"public": "dist"}}', encoding="utf-8")
    (tmp_path / "app.js").write_text("// allow read, write: if true;\n", encoding="utf-8")
    assert FirebaseSecurityRulesOpenGuard().run(tmp_path, mkprofile(tmp_path, features=set())) == []
