---
type: Guard
title: "firebase-security-rules-open"
description: "Committed Firebase security rules grant read or write to everyone, or ship the console's test-mode rule."
timestamp: "2026-12-24T00:00:00Z"
guard_id: "firebase-security-rules-open"
checklist_section: ["7"]
standards: ["OWASP:A01", "CWE-284", "CWE-732"]
---

# Firebase security rules let anyone read or write the data

---

## The threat

A Firebase app's client SDK talks to Firestore, the Realtime Database and Cloud Storage straight
from the browser. The project config the SDK needs ships in every client bundle and is public by
design, so the security rules are the only access control in front of the data. They are the
Firebase equivalent of Supabase row-level security, and missing them has the same result: anyone
can dump, overwrite or wipe the database with a few lines of script.

Three shapes cause it:

- `allow read, write: if true;` (or `allow read, write;` with no condition at all) on the root
  recursive match `/{document=**}`. It is the quickest way to make a prototype work.
- The console's "test mode" rule, `allow read, write: if request.time < timestamp.date(...)`. It is
  open to everyone until the date and closed to everyone after it, at which point the usual fix is
  `if true`.
- `".read": true` / `".write": true` in a Realtime Database `database.rules.json`. RTDB rules
  cascade, so a grant on a node cannot be taken back by a stricter rule beneath it.

Mined from Tasomei/canship (`firebase/open-rules`, `firebase/test-mode-rules`). agentsec had no
Firebase coverage before this guard.

## Why it's often introduced

The Firebase console offers test mode when a database is created, and tutorials start with open
rules so the first query works. The rules file is easy to forget once the app runs, and nothing
fails when it stays open.

## Detection design

1. `applies()` returns `True`: a file-presence check, silent in a repo with no rules file.
2. Files read: any `*.rules` file that declares `service cloud.firestore` or
   `service firebase.storage` (so a custom name from `firebase.json` is still read), and any
   `*.rules.json` whose top-level object holds `"rules"`. A name Firebase does not deploy
   (`firestore.rules.txt`, `.rules-demo`) is not read. Paths under `is_nonproduct_path` (examples,
   tests, fixtures) are not reported.
3. Comments are blanked with layout kept, then a small scanner walks `match <path> {` nesting and
   reads each `allow <ops>: if <condition>;` (an operation list may span lines; string literals,
   escaped quotes included, are skipped). A condition counts as open when it is `true` (with
   any parentheses) or absent.
4. Rules:
   - **`whole-database-open-write`** (CRITICAL): a write (`write`, `create`, `update`, `delete`)
     granted to everyone on the root recursive match, the only match under the service root
     (`/databases/{database}/documents`, `/b/{bucket}/o`), whether the root is its own `match`
     block or the prefix of one (`match /databases/{database}/documents/{document=**}`); or
     `".write": true` at the RTDB root.
   - **`whole-database-open-read`** (HIGH): the same for `read` / `get` / `list`, or `".read":
     true` at the RTDB root.
   - **`test-mode-rules`** (HIGH): a grant whose whole condition is `request.time <
     timestamp.date(y, m, d)`. The message names the date. Severity does not depend on whether
     the date has passed, so the result never changes with the day the scan runs.
   - **`whole-database-any-user-write`** (HIGH): a write on the root recursive match whose whole
     condition is `request.auth != null` (or `request.auth.uid != null`), and `".write": "auth !=
     null"` at the RTDB root. Signing in is not
     authorization: any user can overwrite or delete everyone's data, and with anonymous sign-in
     enabled so can any visitor. From vencentgreat-cmyk/safecode-auditor (FIRE002).
   - **`collection-open-write`** (HIGH): `write`, `update` or `delete` granted to everyone on any
     narrower path, or `".write": true` on a nested RTDB node.
5. The finding anchors on the `allow` (or `".write"`) line. The pragma
   `// security: allow-firebase-security-rules` works on that line or the line above it.

## When NOT to flag

- An open read of a single collection (`match /products/{id} { allow read: if true; }`), including
  a recursive match under one collection (`/products/{allPaths=**}`). Public catalogs, avatars
  and posts are this shape on purpose.
- An open `create` alone: a contact or RSVP form that anyone may submit to but nobody may edit.
- Any condition beyond the bare test-mode comparison, e.g. `request.time < ... && request.auth !=
  null`, and `if false`.
- A rule only in a comment, and an open nested `".read"` in RTDB.
- `request.auth != null` on a read, or on a single collection or user path. In the calibration
  sample these were readable user profiles in chat and social apps, usually beside a stricter
  owner rule, so the shape alone does not say the data is private.

## Tests

`tests/guards/test_firebase_security_rules_open.py` (43 cases): each rule fires, including the
no-condition and parenthesised forms; Storage reports "bucket"; the test-mode date is named; the
scoped and conditional shapes above stay silent; a rules file under a non-deployable name or an
example path is not reported; RTDB root and nested grants with comments in the JSON; the pragma on
the line and above, a pragma on one rule does not silence another, the single-block service root
(Firestore and Storage) as the whole database while a path under one collection stays silent, an
`allow` split over lines, an escaped quote in a rules string and in an RTDB JSON string (each
escape skip has its own test), RTDB any-user writes at the root (and not a
nested or owner-checked one), no findings without a rules file, and the phrase inside a string does not suppress (the pragma-anchoring gate has no placement for `.rules` files, so this test is the check).

Calibration: code search for committed rule files holding `if true` or the test-mode comparison,
118 fetched, 69 under a deployable name. 32 fire: 21 test-mode, 4 whole-database writes, 6
whole-database reads (mostly Storage buckets), 2 open collection writes. Every silent file with an
open grant was a single-collection read or a create-only form, the shapes left out above. A second
sample of 52 deployable files using `request.auth != null`: 3 granted writes on the whole database
to any signed-in user (`whole-database-any-user-write`); 7 more used it for reads on a user path,
which are left out (see above).

## Known bypasses

- A helper function used as the condition (`allow write: if isSignedIn();` where it returns
  `request.auth != null`), and a condition with a redundant clause (`if request.auth != null &&
  true`): only the bare condition is read.

- A condition that is always true but not literally `true` (`if 1 == 1`, `if request.time != null`).
- A helper function that returns `true` (`function isAllowed() { return true; }`).
- Rules deployed from somewhere other than the repo (the console, another repository).
- A Firestore rule that grants everything under one collection that in fact holds every user's
  private data: the guard treats any narrower path read as intentionally public.

## What this guard does NOT prove

That the committed file is the one deployed (`firebase.json` can point elsewhere, and the console
can override it), or that the rules it stays silent on are correct: outside the whole-database
write case, an `auth != null` check still lets any signed-in user read every other user's data
unless the rule also compares `request.auth.uid`.

# Citations

- Firebase documentation, "Avoid insecure rules" and "Fix insecure rules" (Firestore, Realtime
  Database, Cloud Storage security rules).
- vencentgreat-cmyk/safecode-auditor, `safecode_auditor/rules/firestore.py` (FIRE001, FIRE002).
- Tasomei/canship, `src/rules/firebase.ts` (`firebase/open-rules`, `firebase/test-mode-rules`).
- OWASP Top 10 2021, A01 Broken Access Control.
- CWE-284 Improper Access Control; CWE-732 Incorrect Permission Assignment for Critical Resource.
