---
type: Guard
title: "gcp-compute-instance-insecure-settings"
description: "GCP Compute Engine instance with an explicitly insecure setting."
timestamp: "2026-11-21T10:00:00+08:00"
guard_id: "gcp-compute-instance-insecure-settings"
checklist_section: ["6c"]
standards: ["CWE-284", "OWASP:A05"]
---

# GCP Compute Engine instance with an explicitly insecure setting

## The threat

Four Compute Engine settings, each a CIS Google Cloud Foundations control, are written
explicitly in an insecure form on a `google_compute_instance` or
`google_compute_instance_template`:

| Setting | Insecure value | Why |
|---|---|---|
| `can_ip_forward` | `true` | The VM may route packets that are not addressed to or from it, so a compromise can pivot or intercept traffic. Right for NAT/router appliances, wrong for an ordinary VM. |
| metadata `serial-port-enable` | `true` / `1` | Interactive serial console reachable with a project-level credential, outside the normal network and SSH controls. |
| metadata `enable-oslogin` | `false` | Opts the VM out of IAM-managed OS Login; access falls back to unmanaged SSH keys. |
| metadata `block-project-ssh-keys` | `false` | Project-wide SSH keys are accepted by this VM. |

```hcl
resource "google_compute_instance" "web" {
  name           = "web"
  machine_type   = "e2-medium"
  can_ip_forward = true
  metadata = {
    serial-port-enable = "true"
  }
}
```

Mined from HashiCorp's policy-library-gcp-compute-terraform [4]. Those policies also flag the
absence of a setting; this guard deliberately does not, because project-level metadata can set
OS Login and SSH key blocking elsewhere, so absence is not a proven exposure.

## Detection design

1. `applies()` gate: `"terraform" in profile.features`.
2. `iter_terraform_resources()` isolates each `google_compute_instance` and
   `google_compute_instance_template`. Four regexes run over the comment-blanked
   `terraform_code_view`: `can_ip_forward = true`, and the three metadata entries (key bare or
   quoted, `=` or `:`, value bare or quoted, case-insensitive).
3. One MEDIUM finding per insecure setting. Rule ids:
   `gcp-compute-instance-insecure-settings/{ip-forwarding,serial-port-enabled,oslogin-disabled,project-ssh-keys-allowed}`.
   Standards: `["OWASP:A05", "CWE-284"]`.
4. Inline opt-out: `# security: allow-gcp-compute-insecure-settings` anywhere in the block
   (use it on a NAT or router instance).

## When NOT to flag

- Secure values (`can_ip_forward = false`, `serial-port-enable = "false"`,
  `enable-oslogin = "true"`, `block-project-ssh-keys = "true"`).
- The setting absent, a variable reference, or only in a comment.
- Other resource types (for example `google_compute_disk`).

## Tests

| Test | What it checks |
|---|---|
| `test_gcp_compute_flags_ip_forwarding` | Positive: `can_ip_forward = true` fires (**verified_by**). |
| `test_gcp_compute_flags_serial_port_variants` | `"true"`, `"TRUE"`, `"1"`, bare `true`. |
| `test_gcp_compute_flags_quoted_keys_and_colon_form` | Bypass: quoted key and `:` separator. |
| `test_gcp_compute_flags_block_project_ssh_keys_false` | Project SSH keys allowed. |
| `test_gcp_compute_flags_instance_template_and_multiple_settings` | Template resource, several findings. |
| `test_gcp_compute_silent_on_secure_values` / `_when_settings_absent` / `_on_variable_and_comment` / `_on_other_resource` | FP-bait. |
| `test_gcp_compute_pragma_silences` | Suppress pragma. |
| `test_gcp_compute_applies_gate` | `applies()` gate. |

## Known bypasses

- A `metadata` map built by a module or a variable is not evaluated.
- A value computed by a function (`tostring(...)`) is not resolved.

## What this guard does NOT prove

A silent result does not mean the VM is hardened: project-level metadata and organization
policy can still enable the serial port or turn off OS Login.

# Examples

```hcl
# Flags: IP forwarding on an ordinary VM
resource "google_compute_instance" "web" {
  name           = "web"
  can_ip_forward = true
}

# Silent: secure values
resource "google_compute_instance" "web" {
  name           = "web"
  can_ip_forward = false
  metadata = {
    enable-oslogin = "true"
  }
}
```

# Citations

[1] agentsec checklist item `6c-gcp-compute-instance-insecure-settings` (§6c)
[2] CWE-284
[3] OWASP:A05
[4] HashiCorp, policy-library-gcp-compute-terraform,
https://github.com/hashicorp/policy-library-gcp-compute-terraform
