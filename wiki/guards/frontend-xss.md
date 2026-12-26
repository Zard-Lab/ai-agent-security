---
type: Guard
title: "frontend-xss"
description: "Frontend XSS / SRI risk."
timestamp: "2026-06-12T10:08:45Z"
guard_id: "frontend-xss"
checklist_section: ["6a"]
standards: ["ASVS:3.6.1", "OWASP-LLM:LLM05", "OWASP:A03", "OWASP:A08"]
---

# Frontend XSS / SRI risk

_Backfilled 2026-06-12 — documents Dean's guard to the shared guard-design convention._

---

## The threat

Three distinct ways a React frontend ends up rendering attacker-controlled markup or loading
tampered third-party assets — all leading to **XSS / asset compromise** (OWASP A03,
OWASP-LLM:LLM05, the "insecure output handling" angle for LLM-generated text):

1. **`dangerouslySetInnerHTML`** — renders a raw HTML string into the DOM. If that string is
   user content or **LLM output** (a chat answer, a rendered markdown blob), it is a stored/
   reflected XSS vector.
2. **`rehype-raw` without (or before) `rehype-sanitize`** — a markdown pipeline that enables
   raw HTML passthrough. If the sanitizer is missing, raw HTML reaches the DOM unsanitized;
   if `rehypeSanitize` runs *before* `rehypeRaw`, the sanitizer processes the tree before the
   raw HTML exists, so it is silently bypassed. This is a real footgun shipped in many AI-chat
   starters.
3. **Third-party `<script>`/`<link>` without Subresource Integrity (SRI)** — an external asset
   with no `integrity=` hash can be swapped by a compromised CDN and execute in your origin.

## Why it's often introduced

`dangerouslySetInnerHTML` is the path of least resistance for "render this markdown/HTML."
The rehype plugin-order bug is subtle — both plugins are present, so it *looks* safe — and
SRI is simply omitted because the asset "works" without it.

## Detection design

1. **`applies()` gate** — `"frontend" in profile.features`.
2. **Scan root** — `profile.frontend_dir` (or root). Code checks run over
   `.ts/.tsx/.js/.jsx`; the SRI check runs over `.html`.
3. **dangerous-html** (`_dangerous_html`) — flags any line matching `dangerouslySetInnerHTML`
   unless the line *or the line above it* carries `# security: allow-dangerous-html`.
   Severity **high**, rule `frontend-xss/dangerously-set-inner-html`.
   **Vue** (same function, `.vue` files under the scan root): a `v-html`, `:innerHTML` or
   `v-bind:innerHTML` binding (not `data-v-html`) → **high**, rule `frontend-xss/vue-v-html`.
   Silent when the bound expression is empty, a string literal, a ternary between two string
   literals, an i18n call (`$t('...')`, `t('...')`), or is exactly one sanitizer call
   (`DOMPurify.sanitize(...)`, `sanitizeHtml(...)`, `xss(...)`, `filterXSS(...)`) with nothing
   joined to it. A name that only mentions one (`unsanitizedHtml`, `isSanitized ? raw : raw`) or a
   sanitized part concatenated to a raw one (`DOMPurify.sanitize(a) + b`) still fires. Only the
   rendered template is read: a binding inside an HTML comment, or in the `<script>` or `<style>`
   block, is skipped. Comments and blocks are found in one left-to-right scan, so neither can hide
   in the other: a `<script>` line inside a comment opens no block, and a `<` or `<!--` in script
   code opens no comment. A block opens first on its line, or right after another block's closer,
   when the tag name ends there (a `<style-picker>` component in the template is not a block), and
   runs to its closer or the end of the file; a self-closing `<script src="a.js"/>` is not one.
   Inside a tag only a quote right after `=` opens an attribute value, and a `<` ends the tag, so
   template text like `{{ a<b }} it's` cannot hide a comment either.
   The pragma is an HTML comment only (`<!-- security: allow-dangerous-html -->`),
   on the line or the one above; the phrase in an attribute value (with or without `<!-- -->`
   around it) or in template text does not count.
4. **rehype** (`_rehype_raw`) — only for files mentioning rehype-raw. If `rehypeSanitize`/
   `rehype-sanitize` is absent → **high**, rule `frontend-xss/rehype-raw-unsanitized`. If
   present, it parses the `rehypePlugins=[...]` array and flags when `rehypeRaw` appears
   *after* `rehypeSanitize` → **high**, rule `frontend-xss/rehype-order`.
5. **SRI** (`_sri`) — HTML comments are blanked first; then third-party `<script src>` and
   asset `<link href>` (stylesheet / `.css` / `.js`) without `integrity=` are flagged
   **medium**, rules `frontend-xss/script-no-sri` / `frontend-xss/link-no-sri`. "Third-party"
   is decided against an optional `first_party` host allowlist (constructor arg).
6. All findings share standards `["OWASP:A03", "OWASP-LLM:LLM05"]`.

## When NOT to flag

`dangerouslySetInnerHTML` on content that is provably sanitized (e.g. via DOMPurify) — annotate
with `# security: allow-dangerous-html`. A correct rehype order `[rehypeRaw, rehypeSanitize]`
passes. A first-party asset, or one with an `integrity=` attribute, is not an SRI finding;
hosts in the `first_party` allowlist are treated as same-origin.

## Tests

| Test | What it checks |
|---|---|
| `test_frontend_dangerous_html` | `dangerouslySetInnerHTML` use → HIGH |
| `test_frontend_dangerous_html_pragma_ok` | same with allow pragma (on line or line above) → silent |
| `test_frontend_rehype_order` | `rehypeSanitize` before `rehypeRaw` → HIGH (bypassed sanitizer) |
| `test_frontend_sri` | third-party `<script>` without integrity → MEDIUM |
| `test_vue_raw_html_binding_fires` | `v-html` (double/single quotes), `:innerHTML`, `v-bind:innerHTML`, a rendered-markdown call, a ternary with a non-literal branch → HIGH |
| `test_vue_safe_or_text_bindings_are_silent` | interpolation, `$t`/`t` i18n, literals, sanitized, commented-out, `data-v-html`, empty, literal ternary → silent |
| `test_vue_pragma_as_html_comment_on_the_line_or_above` | HTML-comment pragma on the line or above → silent |
| `test_vue_pragma_in_an_attribute_string_does_not_suppress` / `..._two_lines_above_...` | the pragma's reach stays one line, comment only |
| `test_vue_binding_outside_the_frontend_dir_is_not_read` | only the detected frontend dir is scanned |
| `test_vue_a_name_or_partial_sanitizer_still_fires` / `test_vue_a_whole_sanitizer_call_is_silent` | a sanitizer only named, or concatenated to raw input, fires; one whole call (options included) is silent |
| `test_vue_a_comment_inside_an_attribute_value_does_not_suppress` / `..._slash_comment_in_template_text_...` | a `<!-- -->` inside `title="..."` and `// ...` template text are not the pragma |
| `test_vue_a_binding_in_script_or_style_is_not_template` | a `v-html` in a script string or a CSS comment is not read |
| `test_vue_script_or_text_with_a_less_than_does_not_void_a_comment` / `test_vue_template_text_with_a_less_than_and_an_apostrophe_keeps_the_pragma` | `i<n` and `// don't` in `<script setup>`, or `{{ a<b }} it's` in the template, leave a later pragma and a commented-out binding read as comments |
| `test_vue_a_script_or_style_named_component_still_fires` | `<script-editor v-html>` and `<style-picker v-html>` in the template fire, before or after the real blocks |
| `test_vue_block_scan_stays_linear_on_unclosed_openers` | linear growth on 1000 to 8000 block-like openers with no closer (was quadratic) |
| `test_vue_a_block_opener_that_opens_no_block_hides_nothing` | a `<script>` or `<style>` line inside a comment, and a self-closing `<script/>`, leave the binding after them read |
| `test_vue_a_letter_whose_lowercase_is_longer_does_not_shift_a_block` | `İ` (two characters once lowercased) before or inside a block neither hides a later binding nor exposes script code |
| `test_vue_script_code_is_neither_a_comment_nor_template` | `'<!--'` in a script string opens no comment; a block right after another block's closer on the same line is skipped |
| `test_vue_scan_stays_linear_on_repeated_shapes` | linear growth on 2000 to 16000 comments, bindings, cut-short openers and template closers |

## Known bypasses

- **Indirect prop spread** — `<div {...{dangerouslySetInnerHTML: html}} />` or a wrapper
  component hides the keyword from the line scan.
- **Dynamic plugin arrays** — building `rehypePlugins` from a variable, spread, or helper
  (not an inline `[...]` literal) escapes the order check.
- **Templated script tags** — scripts injected at runtime (e.g. via a `<Helmet>` or
  `document.createElement`) aren't in the static `.html` SRI scan.
- **Non-HTML asset loaders** — bundler-injected or dynamically-imported remote modules.
- **Vue binding spellings not read** — an unquoted `v-html=x`, `:innerHTML.prop="x"` and
  `v-bind="{ innerHTML: x }"`. Two bindings on one line give two findings at the same location.
- **Vue outside templates** — `domProps: { innerHTML }` (or an `innerHTML:` prop) in a render
  function, `h()` or JSX, and
  `el.innerHTML = x` in a directive (the latter is `dom-xss-sinks`' shape). A Nuxt app whose
  `package.json` lists `nuxt` but neither `react` nor `vite` is not detected as `frontend`, so the
  guard does not run there.
- **A sanitizer named only by its result** — `v-html="clean"` where `clean` was sanitized in
  `<script>` fires; that is the pragma's job.

## What this guard does NOT prove

That the app is XSS-free. It catches three specific, common shapes; it does not trace data
flow into `dangerouslySetInnerHTML` (so it can't tell sanitized from unsanitized usage on its
own — hence the pragma), and it does not cover DOM-sink XSS, `href="javascript:"`, or
templating outside these patterns.

# Citations

[1] agentsec checklist item `6a-dangerously-set-inner-html` (§6a)
[2] agentsec checklist item `6a-sri-on-cdn-assets` (§6a)
[3] ASVS:3.6.1
[4] OWASP-LLM:LLM05
[5] OWASP:A03
[6] OWASP:A08
