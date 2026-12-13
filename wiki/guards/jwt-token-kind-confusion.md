---
type: Guard
title: "jwt-token-kind-confusion"
description: "A token any signed-in user can mint is accepted by a JWT verifier (cross-JWT confusion)."
timestamp: "2026-12-07T12:00:00Z"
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

_agentsec - 2026-11-26, scope widened 2026-12-07 (#1233)_

**What it covers.** The minting call may sit in the route handler or in a helper the route reaches
within four calls, through functions whose names are defined once in the product code. The payload
may be a dict literal or `dict(...)`, with literal edits before the call. The audience must be a
literal or a repo-wide string constant. The library is PyJWT or python-jose, imported under any name
(`import jwt as _j`, `from jose import jwt`, `from jwt import encode`). Everything else is listed
under Known bypasses.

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
   bound to two different values resolves to nothing. Then every JWT `decode(...)` call (PyJWT,
   python-jose) that pins an `audience=`, with its `issuer=` and `algorithms=`. A verifier whose
   `issuer=` is pinned to something that does not resolve (`self._issuer`) is dropped.
   A JWT call is recognised by what the file's imports bind: `<...jwt>.decode(...)` as before, a
   module alias (`import jwt as _j`, `import jose.jwt as J`, `from jose import jwt as J`), or a
   bare name imported from `jwt`, `jwt.api_jwt` or `jose.jwt` (`from jwt import decode`). So
   `_j.encode(...)` after `import base64 as _j`, or a bare `encode` from `codecs`, is not one.
4. Pass 2: every JWT `encode(...)` that a route handler (decorated with
   `<receiver>.get/post/put/patch/delete/api_route(...)`) requiring an existing session reaches: a
   parameter whose annotation or default matches the shared `AUTH_CALL_NAMED` signal
   (`Depends(<auth-ish>)`, `Security(...)`, an auth-ish `...Dep` alias). The call sits in the
   handler's body, or in a helper the body calls (`name(...)` or `obj.name(...)`), followed by bare
   name at most four calls deep. Only a name defined exactly once in the product code is followed
   (two definitions could be either, so guessing could only invent a finding), and never into
   another route handler. A helper mint that a route handing out tokens also reaches (an
   `OAuth2PasswordRequestForm`, or `login`, `signin`, `signup` or `register` in the handler name or
   path, `-` and `_` ignored) is the token those routes hand out: a signed-in route calling it
   re-issues the caller's own token of the same kind, so it is skipped. Any other route without a
   visible session (router-level auth, a public page, an `HTTPBasic` admin route, the token's own
   refresh route) does not count. The skip does not hold when the signed-in route passes a request
   value (a body, path, query, header, cookie or form parameter, including one constrained by a
   pydantic `Field(...)`) as an argument all the way into the function holding the mint, such as
   `make_token(body["user_id"])` or a wrapper that hands its parameter on, and into the parameter
   the token's subject reads: that mints the token for a user the caller names, which is not a
   re-issue. The subject is the payload's `sub` claim, or when it has none the first of `user_id`,
   `uid`, `userId` and `id` it sets, read by name. A request value that reaches any other parameter
   of the function holding the mint (a lifetime, `make_token(user, body["ttl"])`, a remember-me
   flag, a new password or email) leaves the re-issue skip in place. The trace follows the parameter
   that receives the value, call by call, at most four deep. A function that receives a request value without
   passing it on stops it, so a password-change service `change_password(user, body.new_password)`
   that then rotates the session with `issue_token(user)` is still a re-issue. The session's own
   user, a framework object (`Request`, `Response`, quoted or not), a dependency (`Depends(...)`,
   `Security(...)`) and a dependency alias whose name ends in `Dep`, `Deps` or `Dependency` are not
   request values. The payload is a dict literal or a
   `dict(...)` call (named keywords, optionally after one dict literal), inline or the latest
   assignment (`=` or annotated) to the name before the call, edited by any `name["k"] = v`,
   `del name["k"]`, `.update(...)`, `.setdefault("k", v)`, `.pop("k")`, `.clear()` or `|= {...}`
   between the two, in line-and-column order. A `**` spread, a computed key, a positional
   argument to `dict` that is not a literal, a rebinding to anything but a literal (a walrus or
   tuple target included), or an edit it cannot read makes the claims unknown, and an unknown
   payload claims nothing (a kind marker may be in it).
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
   `type`, `token_type`, `token_use`, `purpose` or `kind` key, and no `typ` header other than `JWT`
   (`headers={"typ": ...}` or `headers=dict(typ=...)`).
7. One rule, `jwt-token-kind-confusion/user-mintable-token-accepted`, severity `medium`, anchored at
   the `jwt.encode` line (in the helper, when the mint is in one), naming up to three matching
   verifiers and, for a helper mint, the first route that reaches it and how many others do. A
   helper reached from several routes is reported once. The guard declares `surfacing = True`:
   it points at an architecture to confirm, ranked below a proven finding of the same severity.
8. Pragma: `# security: allow-jwt-token-kind-confusion`, a COMMENT on any line of the `jwt.encode`
   call (the helper's call for a helper mint; a pragma on the route's call of the helper does not
   suppress). It is line-scoped, read through `comment_view` split on newline so its line numbers match
   the AST's (`pragma_line_set` numbers by `splitlines()`, which drifts below a form feed); the same phrase in a string or docstring,
   or a comment elsewhere in the file, does not suppress.

## When NOT to flag

- A login route. Its credential-form dependency (`OAuth2PasswordRequestForm`, `HTTPBasic...`) is
  what marks it, and minting the session token there is the point. The shared auth signal reads
  `Depends(OAuth2PasswordRequestForm)` as auth (the `OAuth` stem), so this is excluded explicitly.
- A refresh route (`refresh` in the handler name or the route path): re-minting the same kind of token
  is its job.
- A helper mint a login or sign-up route also reaches, when the signed-in route does not pass it a
  request value. The measurement behind this: on the 84-repo corpus the helper walk first added
  three findings, and two of them were a password-change route rotating the session through the
  helper login uses. Both pass the session's user, or a row the update returned, never a request
  value directly, so the narrower rule still skips them (corpus: 1 finding, unchanged).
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
| `test_a_bare_encode_imported_from_the_library_fires` / `test_a_bare_encode_that_is_not_the_librarys_is_not_a_mint` | Both directions on a bare `encode`: imported from `jwt`, `jose.jwt` (aliased) or `jwt.api_jwt` fires; one from `codecs` or a local `def encode` does not |
| `test_a_module_alias_of_the_library_fires` / `test_an_alias_of_another_module_is_not_a_jwt_call` | Both directions on a module alias: `import jwt as _j` and the jose forms fire, `import base64 as _j` does not |
| `test_a_verifier_calling_a_bare_decode_from_the_library_counts` / `test_a_bare_decode_from_another_module_is_not_a_verifier` | The same, on the verifier side |
| `test_a_dict_call_payload_is_read_like_a_literal` | `dict(...)` bound, inline, positional-plus-keywords, and in `.update(...)` / `\|=` |
| `test_a_dict_call_whose_keys_cannot_be_known_claims_nothing` | `dict(**x, ...)`, `dict(var, ...)`, another constructor, an `.update(dict(**x))` |
| `test_a_kind_claim_in_a_dict_call_silences_the_minter` | A kind key in or merged through `dict(...)` |
| `test_a_dict_call_header_typ_is_read_like_a_literal` | Both directions on `headers=dict(...)`: a typed `typ` silences, `JWT` (the keyword winning over the positional) or no `typ` still fires |
| `test_a_mint_in_a_helper_in_another_file_fires_at_the_helpers_encode` | The cross-file helper shape: anchored at the helper's encode, naming the route and the helper |
| `test_a_mint_in_a_helper_in_the_same_file_fires` / `test_a_helper_two_calls_down_or_a_service_method_fires` | Same-file, two-hop and `service.method(...)` helpers |
| `test_the_helper_walk_stops_at_four_calls` | Both directions on the depth cap |
| `test_a_recursive_helper_is_reported_once` / `test_a_helper_reached_from_two_routes_is_reported_once_naming_both` | One finding per encode call |
| `test_a_helper_name_defined_twice_is_not_followed` | An ambiguous name is skipped, even when both definitions mint |
| `test_a_helper_whose_audience_is_a_parameter_claims_nothing` | The documented false negative |
| `test_a_helper_reached_only_by_a_route_without_a_session_is_silent` | Login, refresh and unauthenticated routes do not start the walk |
| `test_a_helper_a_login_route_also_calls_is_a_reissue_not_a_second_kind` | Both directions on the re-issue rule: silent when login reaches the same helper, fires when it reaches another |
| `test_a_reissue_needs_a_route_that_hands_the_token_out` | Router-level-auth, public, own-refresh, `refresh`-named and `HTTPBasic` routes reaching the helper do not silence it; sign-in, sign-up, register and a password form do |
| `test_a_signed_in_route_naming_the_tokens_user_from_the_request_is_not_a_reissue` | A body, path, query, `Field(...)`, keyword, `*`/`**` request value passed into the mint (directly, through a wrapper or a method) keeps the finding; the session user, a framework object (quoted too), a `Depends` or `Annotated` dependency, a `SessionDep` alias, a local, an unrelated call that reads the body, a password-change service that rotates the session without passing the request value on, and a request value into a parameter the subject does not read (directly or through a wrapper) do not |
| `test_the_caller_chosen_check_reads_the_tokens_subject_claim` | Both directions on the subject rule: a request value into a `user_id`-keyed subject fires; one into a `ttl` (positional or keyword) does not, and `sub` wins over an `id` claim a request-chosen email fills |
| `test_a_route_called_by_name_is_not_followed_as_a_helper` | The walk never enters a route handler |
| `test_pragma_on_the_helpers_encode_suppresses_but_not_on_the_routes_call` | The pragma stays at the anchor |
| `test_applies_needs_python_and_fastapi` | The gate |
| `test_an_unparseable_file_is_skipped_not_raised` | Totality |

Every exclusion and every payload-reading branch was mutation-proven: breaking it fails its test.
The #1233 widenings were proven the same way, one mutant per false-positive bait.

## Known bypasses

- A helper mint the walk does not reach: more than four calls down, through a name defined twice
  in the product code, through a dispatch table or a function passed as a value, or reached only
  from a route whose session requirement this guard does not see (below).
- A helper whose `aud` comes from a parameter (`mint(user, audience="app-widget")`): arguments are
  not bound to parameters, so the audience does not resolve.
- A helper a login or sign-up route also reaches is skipped as a re-issue, even if some other route
  uses it to mint a token for a different consumer. The issuing route is recognised by its password
  form or by a word in its name or path, so a public route whose name happens to contain one of
  those words (`/register-webhook`, `/devices/unregister`) counts too. A request value bound to a
  local first (`uid = body["user_id"]; make_token(uid)`) or read off the raw request
  (`(await request.json())["user_id"]`) is not traced, so that signed-in route is still read as a
  re-issue. The same holds inside the function holding the mint: a subject computed into a local
  from the parameter first (`row = db.get(uid); payload = {"sub": row.id}`) is not read as
  request-chosen, and neither is one carried in a claim this guard does not take for the subject
  (`email`, `username`). An unbound method call that passes the instance explicitly
  (`Svc.make(svc, body["uid"])`) binds its arguments one parameter off, and a request value handed
  through a framework helper (`run_in_threadpool(make_token, body["uid"])`) is not followed. A
  request body model whose class name ends in `Dep`, `Deps` or `Dependency` is read as a
  dependency, not a request value.
- In the other direction, a dependency alias whose name does not say so (`CurrentUser`) reads as a
  request value, so passing it into the mint as the token's subject keeps the finding. So does a
  quoted annotation the guard reads by identifier only (`Optional["Request"]`, a quoted
  `"Annotated[dict, Depends(...)]"`), and a route parameter rebound to the session's user under the
  same name (`uid = user; make_token(uid)`), because names are read, not scopes.
- A mint the guard does not recognise as a JWT `encode`: through an instance (`jwt.PyJWT().encode`),
  `getattr(jwt, "encode")`, or the library re-exported through a local module under another name
  (`from app.security import tokens` where `app/security.py` does `import jwt as tokens`). A
  re-export that keeps the name `jwt` is read.
- The payload is built in a way the guard does not read: a `**` spread, a helper that returns it, a
  computed key, a `dict(...)` with a non-literal positional, or a settings object. Its claims are
  unknown, so nothing is claimed. Literal edits of a named dict before the call
  (`payload["aud"] = ...`, `del`, `.update(...)`, `.setdefault(...)`, `.pop(...)`, `.clear()`,
  `|=`) are read.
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

