---
type: Guard
title: "saml-signature-validation-disabled"
description: "SAML signature validation is turned off or not required in the service-provider configuration."
timestamp: "2026-12-03T12:00:00Z"
guard_id: "saml-signature-validation-disabled"
checklist_section: ["2a"]
standards: ["CWE-347", "OWASP:A07"]
---

# SAML signature validation is turned off or not required

## The threat

A SAML service provider that does not insist on a signature over the response or the assertion
accepts a document anyone can write. The attacker names any account in an unsigned assertion
(an administrator included) and posts it to the assertion consumer URL; single sign-on then
issues a session for that account with no password and no second factor. Public intrusion
reporting lists forged or unsigned SAML assertions as a federation-takeover step. The weakness is
CWE-347 (Improper Verification of Cryptographic Signature), OWASP A07.

## Detection scope

- Applies when: any of `python`, `javascript`, `typescript`, `java`, `ruby` in `profile.features`.
  There is no SAML stack feature (and none is added); the check is gated by file content: the file
  (or its path) must name SAML. python3-saml's own `settings.json` never says "saml" in its body,
  so a path such as `saml/settings.json` also qualifies.
- Scanned files: `.py .js .jsx .ts .tsx .mjs .cjs .java .kt .rb .json .yaml .yml .properties .conf
  .cfg .ini .toml`, skipping test, example, fixture and migration paths (`is_nonproduct_path`).
- Comments and Python docstrings are blanked before matching; string values are kept because the
  settings are written as string keys.

## Rules

| Rule ID | Severity | Trigger |
|---|---|---|
| `saml-signature-validation-disabled/strict-mode-off` | HIGH | python3-saml / java-saml `"strict": False` / `onelogin.saml2.strict=false` in a file with toolkit context (`onelogin`, `python3-saml`, `entityId`). The toolkit documents strict mode as the switch that rejects unsigned or malformed messages |
| `saml-signature-validation-disabled/signatures-not-required` | HIGH | pysaml2 family (the `want_response_signed` key: pysaml2, djangosaml2, django-saml2-auth) sets both the response and the assertion requirement false, every occurrence |
| `saml-signature-validation-disabled/signature-requirement-partial` | MEDIUM, surfacing | Same family: response requirement false, assertion requirement not configured (its default is also off) |
| `saml-signature-validation-disabled/signatures-optional` | MEDIUM, surfacing | Another toolkit (python3-saml, java-saml, passport-saml / @node-saml, samlify, ruby-saml) sets assertions-signed false together with the response or message requirement false. Some of these toolkits still demand one valid signature, so this is a configuration to confirm |
| `saml-signature-validation-disabled/idp-cert-missing` | MEDIUM, surfacing | A passport-saml / @node-saml strategy built from an object literal with no `cert` / `idpCert`, no spread and no arrow callback |

Key spellings read (any case, underscore optional): `wantAssertionsSigned` / `want_assertions_signed`,
`wantAuthnResponseSigned` / `want_response_signed`, `wantMessagesSigned` / `want_messages_signed`,
as `key: false`, `key=false`, `"key": false`, `[:key] = false` and `:key => false`.

A requirement set true (or to a variable, an environment lookup or anything not literally off)
anywhere in the file keeps the guard silent for that family: some signature is required. A response
or message requirement on with assertions off is the supported "signature at message level" shape.

## Opt-out

`# security: allow-saml-signature-optional` (`//` in JS, Java and Kotlin) as a real comment anywhere
in a file silences it for that file. A string or docstring quoting the phrase does not.

## Known bypasses / false negatives

| Bypass | Why missed |
|---|---|
| The flag reaches the setting through a variable, a function call or an environment lookup | Only literal `false` / `False` / `0` / `no` / `off` values are read |
| Spring Security SAML | No configuration key reliably turns signature verification off; a custom validator that always succeeds is a code shape, not a setting, so it is not covered |
| ruby-saml with no `idp_cert` / fingerprint | The certificate is assigned piecemeal across a settings object; reading its absence statically is too noisy |
| A dev settings block set false while a prod block sets true in the same file | Any occurrence set true keeps the file silent |
| Settings built from JSON/YAML files outside the scanned suffix list, or XML metadata | Not read |

## False positive scenarios

| Scenario | Why it fires | How to handle |
|---|---|---|
| python3-saml's documented demo settings (both signed flags false, strict true) shipped as the production config | `signatures-optional` (MEDIUM, surfacing) sees both requirements off | Turn the requirements on, or confirm the library still demands a signature and suppress with the pragma |
| An IdP that signs at a layer the config cannot show (a gateway terminating SAML) | The config has the requirement off | Pragma |

## Checklist mapping

`2a-saml-signatures-required` (PARTIAL: configuration shapes for the toolkits listed above only).

## Standards

- CWE-347 (Improper Verification of Cryptographic Signature)
- OWASP:A07 (Identification and Authentication Failures)

## Related guards

- `jwt-alg`: the same class of failure (an unverified signature) for JWTs.

# Examples

```python
SAML_SETTINGS = {"strict": False, "sp": {"entityId": "https://app.example/metadata"}}  # flagged
```

# Citations

[1] agentsec checklist item `2a-saml-signatures-required` (§2a)
[2] CWE-347
[3] OWASP:A07
