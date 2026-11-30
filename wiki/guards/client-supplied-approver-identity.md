---
type: Guard
title: "client-supplied-approver-identity"
description: "An approve, reject or request-revision route records an approver identity taken from the request body instead of the authenticated user."
timestamp: "2026-11-21T00:00:00Z"
guard_id: "client-supplied-approver-identity"
checklist_section: ["4"]
standards: ["OWASP-LLM:LLM06", "OWASP:A01", "OWASP-ASI:ASI03", "CWE-639"]
---

# Approve/reject route records an approver identity taken from the request body

_Author — 2026-11-21_

---

## The threat

A human-in-the-loop gate is only as good as the answer to "who approved this?". When the route that
records an approval takes the approver's identity from the request body (`decided_by_user_id`,
`approved_by`, `approver_id`, `approver_email`, `human_approver`) instead of from the authenticated
session, any caller who can reach the endpoint can approve an agent's action while naming someone
else (a manager, an admin) as the approver. The audit trail then attributes a self-approved action
to a human who never saw it, which defeats the oversight the gate exists for (OWASP LLM06 excessive
agency, OWASP A01 broken access control, ASI03 identity and privilege abuse, CWE-639 authorization
bypass through a user-controlled key). Mined from the agent-threat-rules rule for a client-supplied
approver identity, where an agent-orchestration product trusted a `decidedByUserId` field.

## Why it's often introduced

The approval payload is modelled as "who decided, and what" because the UI or a chat bridge already
knows the user, and the handler persists the whole model. Nobody notices the identity is
attacker-controlled because the happy path always sends the right value.

```python
class Decision(BaseModel):
    decided_by_user_id: str      # client-controlled

@router.post("/agent-actions/{action_id}/approve")
async def approve(action_id: str, body: Decision):
    db.record(action_id, approved_by=body.decided_by_user_id)   # spoofable
```

## Detection design

1. `applies()`: the repo has Python source (`"python" in profile.languages`).
2. Scans `.py` files under the detected Python dirs (`python_scan_dirs`, `iter_files`), skipping
   non-product paths (`is_nonproduct_path`: tests, fixtures, examples). Files are parsed with
   `safe_ast_parse`. A repo-wide class index maps class name to its annotated field names and
   base-class names, so a model defined in `schemas.py` and an inherited field both resolve.
3. A handler is a route when a decorator is a call on `.post/.put/.patch/.route/.api_route` whose
   path (first positional argument, or `path=`/`rule=`) ends in `/approve`, `/reject`,
   `/request-revision` or `/request_revision`, with an optional trailing slash.
4. Field names are normalised (lowercase, no `_`/`-`), so `decided_by_user_id` and
   `decidedByUserId` both match the identity set `decidedbyuserid, approvedby, approverid,
   approveremail, humanapprover`.
5. The handler is flagged when it READS an identity field from the body, in one of three shapes:
   `body.<field>` on a parameter annotated with a model class that declares the field (also through
   `Annotated[...]`, `Optional[...]`, `X | None`, string annotations); `body["<field>"]` /
   `body.get("<field>")` on a `dict`-typed parameter; or Flask/Starlette request access
   (`request.json[...]`, `request.get_json().get(...)`, `request.form[...]`, `await request.json()`,
   or a local assigned from one of those).
6. A read that sits inside a comparison (`if body.approved_by != current_user.id: raise ...`) is the
   validation form and does not count. If every read is a comparison, or nothing reads the field,
   the handler is silent.
7. Pragma: `# security: allow-client-supplied-approver-identity` anywhere in the file (a comment, not
   a string) silences the file; the class index still learns the file's models.
8. One finding per handler, MEDIUM, rule `client-supplied-approver-identity/approver-from-request-body`,
   standards `OWASP-LLM:LLM06`, `OWASP:A01`, `OWASP-ASI:ASI03`, `CWE-639`.

## When NOT to flag

- The handler records `current_user.id` (or the auth dependency's principal) and the model has no
  approver field.
- The body field exists but is only compared with the authenticated identity, or never read.
- The route is not an approve/reject/request-revision action, or is a `GET`.
- The model class cannot be resolved by name in the scanned tree.
- A trusted bridge integration (chat bot, workflow engine) acting on behalf of a human, authenticated
  by a service credential, legitimately names the human in the body. This is an irreducible false
  positive, which is why the finding is MEDIUM and a review signal. Use the pragma on the reviewed
  handler's file.

## Tests

| Test | What it checks |
|---|---|
| `test_fastapi_body_model_identity_used_fires` | Planted case: approve route with a model identity field written to the record |
| `test_route_suffix_variants_fire` | `/approve`, `/reject`, `/request-revision`, `/request_revision`, trailing slash |
| `test_model_defined_in_another_file_and_inherited_fires` | Bypass: model in another module, field inherited, `Annotated[...]` annotation |
| `test_flask_request_json_forms_fire` / `test_dict_typed_body_parameter_fires` | Flask `request.get_json()` / `request.json.get` and `dict` bodies |
| `test_authenticated_user_is_used_is_silent` | FP-bait: handler uses `current_user.id` and the model has no approver field |
| `test_identity_field_validated_against_auth_user_is_silent` | FP-bait: the field is only compared with the authenticated user |
| `test_identity_field_present_but_never_read_is_silent` | FP-bait: audit model carries the field, handler ignores it |
| `test_non_approval_route_with_identity_field_is_silent` | FP-bait: other route names and `GET` |
| `test_unresolvable_model_class_is_silent` | Imported class that cannot be resolved |
| `test_tests_directory_and_pragma_are_silent` / `test_syntax_error_file_does_not_crash` / `test_applies_requires_python` | Test trees, pragma, malformed source, `applies()` |

## Known bypasses

- Express/Node, Go, Java and other frameworks are not read; only Python routes are.
- The route is matched by decorator path suffix. A route registered with `add_api_route(...)`, a
  router-prefix-only path (the suffix lives in `APIRouter(prefix=...)`), or a name that is not one of
  the three suffixes is invisible.
- The identity is reached through a helper (`record(body)` receiving the whole model, or
  `body.model_dump()`), not an attribute read in the handler body.
- A model type that is only resolvable at runtime or is defined by `TypedDict`/dynamic construction.
- A read mixed with a comparison (`approver = body.approved_by or current_user.id` is a boolean
  expression, not a comparison, and does fire; `body.approved_by == x and use(body.approved_by)`
  is read inside a comparison only for the first use but the second use is outside and fires).

## What this guard does NOT prove

Silence does not prove the approver is authenticated: it only means no Python approve/reject route
visibly reads a client-supplied identity field. It does not verify that the handler's own
authentication dependency is present or correct, or that the approval is authorised for that user.

# Citations

[1] agentsec checklist item `4-client-supplied-approver-identity` (§4)
[2] OWASP-LLM:LLM06 (excessive agency), OWASP:A01, OWASP-ASI:ASI03, CWE-639
[3] agent-threat-rules, client-supplied approver identity rule
