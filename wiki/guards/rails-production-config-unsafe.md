---
type: Guard
title: "rails-production-config-unsafe"
description: "A Rails app's production config renders stack traces to visitors or deserializes cookies with Marshal."
timestamp: "2026-12-24T00:00:00Z"
guard_id: "rails-production-config-unsafe"
checklist_section: ["6a"]
standards: ["OWASP:A05", "CWE-489", "CWE-502"]
---

# Rails production config shows stack traces to visitors or loads cookies with Marshal

---

## The threat

Two one-line Rails settings change what a production app hands to anyone who can reach it.

- `config.consider_all_requests_local = true` in `config/environments/production.rb` treats every
  request as if it came from the developer's machine. Any unhandled error then renders the full
  debug page: the exception, the stack trace, source lines around the failing call, request
  parameters and environment details. It is Rails' version of Django's `DEBUG = True`, and it is
  usually left on after debugging a production-only bug.
- `cookies_serializer = :marshal` makes Rails decode signed and encrypted cookies with
  `Marshal.load`. The signature stops tampering only while `secret_key_base` stays secret. Once it
  leaks (a committed `secrets.yml`, a `.env` in an image, a log line), anyone can sign a cookie
  holding a Marshal gadget chain and run code on the server. With `:json`, the default since Rails
  4.1, the same leak lets an attacker forge a session but not execute code.

Mined from Brakeman's `CheckDetailedExceptions` and `CheckCookieSerialization`. agentsec's Ruby
guards covered code-level issues (SQL and command injection, deserialization, reflection, mass
assignment, TLS) but no Rails configuration.

## Why it's often introduced

`consider_all_requests_local` gets turned on to see a stack trace for a bug that only happens in
production, and stays. `:marshal` survives in apps first generated before Rails 4.1: the upgrade
added `config/initializers/cookies_serializer.rb` set to `:hybrid` in new apps, but older apps kept
the explicit `:marshal` line. `:json` is the framework default only under `load_defaults 7.0`;
before that it came from the generated initializer, so an older app with no explicit setting still
runs Marshal (see Known bypasses).

## Detection design

1. `applies()`: `"ruby" in profile.features`.
2. Files: `config/environments/production.rb`, `config/application.rb` and anything under
   `config/initializers/`, at any depth (monorepos), matched on whole path segments
   (`myconfig/application.rb` is not one). Paths under `is_nonproduct_path` (`spec/dummy`,
   `test/dummy`, fixtures) are not reported. Generator templates are not skipped: a
   `lib/generators/*/templates/config/initializers/*.rb`, a vendored gem's or an engine's config
   files are read like the app's.
3. Rules, each matching a live assignment at the start of a line. Only code is read: a `#`
   comment, a `=begin`/`=end` block and a heredoc body never match. A heredoc body is skipped only
   when its terminator line is found below it; an opener that is never closed (`arr <<b`, a
   `<<EOS` inside a string) is read as code, and `class <<self` is a singleton class, not a
   heredoc, so neither can hide a real setting under it.
   - **`detailed-exceptions-in-production`** (MEDIUM): `config.consider_all_requests_local = true`,
     only in `production.rb`. The same line in `development.rb` or `test.rb` is the intended use.
   - **`marshal-cookie-serializer`** (HIGH): `config.action_dispatch.cookies_serializer =
     :marshal`, with or without the `Rails.application.` prefix, in any of the files above.
4. The finding anchors on the assignment's line. The pragma
   `# security: allow-rails-production-config` works as a comment on that line or the line above it.

## When NOT to flag

- `:json`, `:message_pack` and `:hybrid`. `:hybrid` still reads old Marshal cookies while writing
  JSON. Brakeman does flag `:hybrid` (medium confidence); this guard deliberately does not, because
  it is the documented migration state.
- `consider_all_requests_local = true` outside `production.rb`.
- A production config that reaches the same settings through another environment file
  (`staging.rb`): only `production.rb` is read for the first rule.

## Tests

`tests/guards/test_rails_production_config_unsafe.py` (34 cases): both rules fire, the serializer in
an initializer, `application.rb` and a nested app; both in one `production.rb`; the safe values,
other environments, commented-out lines, `=begin` blocks, heredoc bodies, look-alike paths and
`spec/dummy` stay silent (and the setting after a block or heredoc, under `class <<self`, or
after an unclosed `<<` still fires, and the scan stays linear on unclosed openers); the
pragma on the line and above, and the phrase inside a string does not suppress; the guard does not
apply without Ruby.

Calibration: a code search found `consider_all_requests_local = true` in 134 committed
`production.rb` files and `cookies_serializer = :marshal` in 282 files. In a 30-result sample of
each, 28 of 30 and 16 of 30 were the live config files above; the rest were backups, Brakeman
ignore files and other scanners' rule fixtures, none of which this guard reads.

## Known bypasses

- The setting made through an environment variable or a ternary
  (`config.consider_all_requests_local = ENV["DEBUG"] == "1"`, `= ENV["X"] ? :marshal : :json`), or a
  string value (`"marshal"`): not the literal. A modifier conditional (`= :marshal if ENV["LEGACY"]`)
  and a `:marshal` inside `if Rails.env.development?` do fire.
- No explicit `cookies_serializer` at all in an app on `load_defaults` older than 7.0: Rails then
  uses Marshal, and there is no line to match.
- Other spellings: `Rails.application.config.consider_all_requests_local = true` in `production.rb`,
  `consider_all_requests_local = true` in `config/application.rb` (every environment, production
  included), `config.cookies_serializer` and `Rails.configuration.action_dispatch...`. A controller
  overriding `show_detailed_exceptions?` (which Brakeman flags) is not read.
- A custom environment that runs in production under another name (`staging.rb`, `prod.rb`).
- `config.action_dispatch.show_exceptions` and a custom exceptions app that renders details:
  other ways to leak the same information.

## What this guard does NOT prove

That `secret_key_base` has leaked (the Marshal finding is a latent RCE that a leak activates), that
the production environment is the one deployed, or that the app has no other way to show errors.
Brakeman covers far more Rails surface (CSRF skips, `render` with params, `html_safe`, redirects);
this guard is the two configuration checks with no benign production reading.

# Citations

- Brakeman, `CheckDetailedExceptions` and `CheckCookieSerialization`.
- Rails guides, "Configuring Rails Applications" (`consider_all_requests_local`,
  `action_dispatch.cookies_serializer`) and "Upgrading from Rails 4.0 to Rails 4.1" (cookies
  serializer).
- CWE-489 Active Debug Code; CWE-502 Deserialization of Untrusted Data.
- OWASP Top 10 2021, A05 Security Misconfiguration.
