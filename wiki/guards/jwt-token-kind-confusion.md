---
type: Guard
title: "jwt-token-kind-confusion"
description: "A token any signed-in user can mint is accepted by a JWT verifier (cross-JWT confusion)."
timestamp: "2026-11-26T18:00:00Z"
guard_id: "jwt-token-kind-confusion"
checklist_section: ["2a"]
standards: ["ASVS:9.2.2", "CWE-290", "OWASP:A07", "SOC2:CC6.1"]
---

# A token any signed-in user can mint is accepted by a JWT verifier

A JWT verifier that checks the signature, `aud`, `iss` and `exp` correctly can still accept the wrong
token: one of a different KIND that happens to share its key and claims. RFC 8725 calls this cross-JWT
confusion. This guard surfaces the most direct form of it in a FastAPI app: a route any signed-in user
can call mints a token that a `jwt.decode` elsewhere in the same repo would accept, and nothing in the
token says what kind it is.

_agentsec - 2026-11-26_

---

## The threat

Most apps mint more than one kind of JWT: a session token, a short-lived widget or embed token, a
websocket ticket, an invite or download link, an identity assertion for an SSO bridge. If two kinds are
signed with the same key and carry the same `aud`/`iss`, every verifier that accepts one accepts the
other. When one of the minting routes is open to any signed-in user, that user can mint, for
themselves, a token that a higher-trust verifier treats as an assertion from somewhere else.

A production audit of a FastAPI SaaS found this shape: a session-gated route minted a short-lived
widget token, and the verifier that accepted it also backed a sign-in route that read a valid token
as an identity assertion from another system. Any signed-in account could mint a token that the
sign-in route accepted as that other system's assertion.

Standards on the finding: `OWASP:A07` (Identification and Authentication Failures) and `CWE-290`
(Authentication Bypass by Spoofing). The checklist item adds `ASVS:9.2.2`: a service validates a
token's type and intended purpose before accepting its contents.

## Why it's often introduced

Each token kind is added separately, usually by copying the nearest working one:

```python
@router.post("/api/widget-token")
async def generate_widget_token(user: dict = Depends(verify_token)) -> dict:
    payload = {"sub": user["id"], "aud": "app-widget", "iss": "app-host", "exp": ...}
    return {"token": jwt.encode(payload, widget_secret, algorithm="HS256")}

# elsewhere, the verifier a sign-in route also trusts
def validate_widget_token(token: str) -> dict:
    return jwt.decode(token, widget_secret, algorithms=["HS256"],
                      audience=WIDGET_TOKEN_AUDIENCE, issuer="app-host")
```

Both halves are correct in isolation, and every single-call JWT check (the algorithm pinned, claims
verified, a short `exp`) passes. The flaw only exists between them.

## Detection design

1. `applies()`: `python` and `fastapi` in `profile.features`.
2. Files: every `.py` file under `python_scan_dirs`, parsed with `safe_ast_parse`. Verifiers,
   constants and minters are read from product paths only (`is_nonproduct_path`), so a test that
   decodes the token it just minted is not a verifier, and a test app's route is not a minter.
3. Pass 1, repo-wide: module-level string constants (`NAME = "..."`, `NAME: str = "..."`), resolved
   by bare name, so an `audience=WIDGET_TOKEN_AUDIENCE` imported from `constants.py` resolves; a name
   bound to two different values resolves to nothing. Then every `<...jwt>.decode(...)` call
   (PyJWT, python-jose) that pins an `audience=`, with its `issuer=` and `algorithms=`. A verifier
   whose `issuer=` is pinned to something that does not resolve (`self._issuer`) is dropped.
4. Pass 2: every `<...jwt>.encode(...)` in a route handler (decorated with
   `<receiver>.get/post/put/patch/delete/api_route(...)`) that requires an existing session: a
   parameter whose annotation or default matches the shared `AUTH_CALL_NAMED` signal
   (`Depends(<auth-ish>)`, `Security(...)`, an auth-ish `...Dep` alias). The payload is a dict
   literal, inline or the latest assignment (`=` or annotated) to the name before the call, edited
   by any `name["k"] = v`, `del name["k"]`, `.update(...)`, `.setdefault("k", v)`, `.pop("k")`,
   `.clear()` or `|= {...}` between the two, in line-and-column order. A `**` spread, a computed key,
   a rebinding to anything but a literal (a walrus or tuple target included), or an edit it cannot
   read makes the claims unknown, and an unknown payload claims nothing (a kind marker may be in it).
5. A verifier only counts when it is SHARED. The guard walks up the callers of the function the
   decode sits in (at most four levels, by bare name, stopping at a route handler): some level has
   two or more distinct callers. Two routes that reach it through different chains meet this at the
   level where the chains split. A decode inside its own route, or behind a helper with
   one caller, is a dedicated verifier, and a token minted for it is "distinct `aud` per kind" done
   right, so it is left alone. This is what keeps the common download-link and invite-token shapes
   silent.
6. It fires when the payload's `aud` is one a verifier pins, the verifier's `issuer` (when pinned)
   equals the payload's `iss`, the verifier's `algorithms` (when they resolve) include the minting
   `algorithm=` (PyJWT's default `HS256` if none), and the token has no kind marker: no `typ`,
   `type`, `token_type`, `token_use`, `purpose` or `kind` key, and no `headers={"typ": ...}` other
   than `JWT`.
7. One rule, `jwt-token-kind-confusion/user-mintable-token-accepted`, severity `medium`, anchored at
   the `jwt.encode` line, naming up to three matching verifiers. The guard declares `surfacing = True`:
   it points at an architecture to confirm, ranked below a proven finding of the same severity.
8. Pragma: `# security: allow-jwt-token-kind-confusion`, a COMMENT on any line of the `jwt.encode`
   call. It is line-scoped, read through `comment_view` split on newline so its line numbers match
   the AST's (`pragma_line_set` numbers by `splitlines()`, which drifts below a form feed); the same phrase in a string or docstring,
   or a comment elsewhere in the file, does not suppress.

## When NOT to flag

- A login route. Its credential-form dependency (`OAuth2PasswordRequestForm`, `HTTPBasic...`) is
  what marks it, and minting the session token there is the point. The shared auth signal reads
  `Depends(OAuth2PasswordRequestForm)` as auth (the `OAuth` stem), so this is excluded explicitly.
- A refresh route (`refresh` in the handler name or the route path): re-minting the same kind of token
  is its job.
- A route that mints tokens FOR that verifier on purpose (a session-exchange endpoint whose output is
  meant to be the session token). Record that with the pragma on the `jwt.encode` line:
  `# security: allow-jwt-token-kind-confusion`.

## Tests

| Test | What it checks |
|---|---|
| `test_jwt_token_kind_confusion_flags_session_route_minting_a_verifier_token` | The audited shape across four files (constant, minting route, verifier, its two consumers): one finding, rule, severity, location, the verifier named |
| `test_the_finding_is_a_review_signal` | `_is_review_finding` is True on a real run (the `surfacing` declaration does what it says) |
| `test_inline_payload_dict_fires` | A payload passed inline, not via a name |
| `test_the_latest_binding_of_the_payload_name_is_the_one_read` | An earlier binding with another `aud` does not hide the encoded one |
| `test_python_jose_security_and_dep_alias_forms_fire` | `from jose import jwt`, `Security(...)`, a `...Dep` alias, `Annotated[..., Depends(...)]` |
| `test_a_verifier_with_no_issuer_pin_still_matches` | A verifier pinning only `audience` |
| `test_a_typ_header_of_plain_jwt_is_not_a_kind_marker` | `headers={"typ": "JWT"}` still fires |
| `test_login_route_with_a_password_form_is_silent` | Password forms (empty and explicit `Depends`) and `HTTPBasic` |
| `test_refresh_route_is_silent_but_the_same_route_otherwise_fires` | Both directions on the refresh exclusion |
| `test_route_without_a_session_dependency_is_silent` | A route that only takes a DB session |
| `test_a_kind_claim_or_typed_header_silences_the_minter` | Each of the six kind keys, and a typed `typ` header |
| `test_a_kind_claim_added_after_the_payload_literal_silences_the_minter` | A marker stored, updated, defaulted or merged onto the payload before the call; a non-kind store, or a marker after the call, still fires |
| `test_a_payload_whose_keys_cannot_be_known_claims_nothing` | A `**` spread, a helper rebinding, a computed key, an opaque `.update(...)` |
| `test_edits_on_the_binding_or_call_line_are_ordered_by_column` | A marker sharing the binding's or the call's line counts only on the right side of it |
| `test_a_tuple_or_walrus_edit_of_the_payload_claims_nothing` | A tuple-target store or a walrus rebinding |
| `test_a_removed_kind_claim_no_longer_marks_the_token` | Both directions: `del`, `.pop`, `.clear()` of the marker fire; removing another claim stays silent |
| `test_an_annotated_payload_binding_is_read` | Both directions on `payload: dict = {...}` |
| `test_claims_stored_after_the_payload_literal_are_the_ones_read` | Both directions on stored `aud`: a match fires, a distinct one and an overwritten one stay silent |
| `test_a_distinct_audience_is_silent` / `test_a_distinct_issuer_is_silent` | The minter's own `aud` or `iss` |
| `test_an_unresolvable_verifier_issuer_claims_nothing` | `issuer=self._issuer` |
| `test_an_rs256_only_verifier_does_not_accept_an_hs256_minter` | Algorithm compatibility, and the HS256 default |
| `test_a_verifier_that_lives_only_in_tests_is_not_a_verifier` / `test_a_minter_inside_tests_is_not_anchored` | Product paths only |
| `test_a_constant_bound_to_two_values_resolves_to_nothing` | A clashing constant claims nothing |
| `test_a_verifier_with_one_consumer_is_that_consumers_own` | Both directions on the shared-verifier rule: one consumer silent, two fire |
| `test_a_decode_inside_its_own_route_is_a_dedicated_verifier` | The download-link shape stays silent |
| `test_a_verifier_reached_through_a_helper_chain_still_counts_its_consumers` | Consumers found two calls up |
| `test_the_caller_walk_stops_at_four_levels` | Both directions on the depth cap: four levels fires, five is silent |
| `test_a_minter_with_no_iss_does_not_match_an_issuer_pinned_verifier` | A token missing the pinned `iss` |
| `test_no_verifier_means_no_finding` | A minter with nothing to confuse |
| `test_pragma_comment_on_the_encode_line_suppresses` / `test_pragma_on_a_continuation_line_of_the_call_suppresses` | The line-scoped opt-out |
| `test_pragma_inside_a_string_literal_does_not_suppress` / `test_pragma_elsewhere_in_the_file_does_not_suppress` | The comment-only, line-scoped contract (#424) |
| `test_applies_needs_python_and_fastapi` | The gate |
| `test_an_unparseable_file_is_skipped_not_raised` | Totality |

Every exclusion and every payload-reading branch was mutation-proven: breaking it fails its test.

## Known bypasses

- The minting call sits in a helper the route calls, not in the handler body.
- The payload is built in a way the guard does not read: `dict(...)`, a `**` spread, a helper that
  returns it, a computed key, or a settings object. Its claims are unknown, so nothing is claimed.
  Literal edits of a named dict before the call (`payload["aud"] = ...`, `del`, `.update(...)`,
  `.setdefault(...)`, `.pop(...)`, `.clear()`, `|=`) are read.
- The audience comes from configuration (`settings.WIDGET_AUD`, an env var), so it resolves on neither
  side.
- A route whose session requirement sits in the decorator or the router
  (`@router.post(path, dependencies=[Depends(verify_token)])`, `APIRouter(dependencies=[...])`)
  rather than in a parameter is read as unauthenticated and stays silent.
- A non-FastAPI router (Flask, Django), or a JWT library other than PyJWT/python-jose (`authlib`,
  `joserfc`).
- A verifier that pins no `audience=` at all is not read, although it accepts every token its key
  signs.
- Consumers are counted by bare function name, so a verifier helper whose name collides with another
  function can read as shared (a false positive), and one reached only through a renamed alias or a
  dispatch table reads as unshared (a false negative).

## What this guard does NOT prove

- It does not tell user roles apart. A minter only an admin can reach fires the same as one any
  signed-in user can reach; a token only admins can mint is usually the lower risk, and the pragma
  records that.
- It does not resolve keys. A verifier that uses a different key than the minter rejects the token, so
  the finding is a place to check, not a proven bypass.
- A payload built with a `**` spread (`{**base_claims, "aud": ..., "iss": ...}`) is a false negative
  even when nothing it spreads is a kind claim: the guard cannot see the spread's keys, so it
  claims nothing rather than fire on a token that may be marked. The same holds for a computed key.
- It does not check that a verifier enforces a kind marker. A minter that sets `purpose` is silenced
  even if no verifier reads it; that is a known false negative. A verifier that enforces a kind on
  one of its paths and not another has the same gap.
- It sees one direction of the confusion (a self-mintable token reaching a verifier). Two server-side
  minters that share a key and claims, with no user-reachable route, are not reported.
- Tokens minted by another service (a real identity assertion from another system) are invisible:
  only the repo's own `jwt.encode` calls are read.

# Citations

[1] agentsec checklist item `2a-jwt-token-kinds-distinguished` (section 2a, Token Security): standards
`OWASP:A07`, `ASVS:9.2.2`, `SOC2:CC6.1`; CWE `CWE-290`.

[2] RFC 8725, JSON Web Token Best Current Practices: section 2.8 (Cross-JWT Confusion), section 3.11
(Use Explicit Typing), section 3.12 (Use Mutually Exclusive Validation Rules for Different Kinds of
JWTs). https://www.rfc-editor.org/rfc/rfc8725

[3] OWASP ASVS 5.0, V9.2 Token Content, requirement 9.2.2 (validate the token's type and intended
purpose before accepting its contents).

[4] CWE-290, Authentication Bypass by Spoofing (mapping usage: Allowed).
https://cwe.mitre.org/data/definitions/290.html

[5] OWASP Top 10 2021, A07 Identification and Authentication Failures.

