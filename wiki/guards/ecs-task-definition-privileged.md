---
type: Guard
title: "ecs-task-definition-privileged"
description: "ECS task definition runs a privileged container."
timestamp: "2026-11-21T12:00:00+08:00"
guard_id: "ecs-task-definition-privileged"
checklist_section: ["6c"]
standards: ["CWE-250", "OWASP:A05"]
---

# ECS task definition runs a privileged container

## The threat

A container with `privileged = true` runs with all Linux capabilities and host device access. An escape from the application inside it (a code-execution tool, a prompt-injected shell step) owns the container instance and its instance role. CWE-250, OWASP:A05.

Mined from the AWS Foundational Security Best Practices Sentinel policy set (`ecs-non-privileged-container-definitions`).

## Why this guard fits the stack

The bad pattern in a FastAPI + LLM/RAG deployment:

```hcl
resource "aws_ecs_task_definition" "agent" {
  family = "agent"
  container_definitions = jsonencode([{
    name       = "tool-runner"
    image      = "tool-runner:latest"
    privileged = true
  }])
}
```

## Detection design

1. `applies()` gate: `"terraform" in profile.features`; scans `.tf` files, skipping non-product paths.
2. `iter_terraform_resources()` isolates each `aws_ecs_task_definition`. The comment-blanked `terraform_code_view()` is searched for `privileged = true` (HCL map form) and `"privileged": true` (including the escaped-quote form inside a quoted string).
3. Heredoc bodies are blanked by the code view, so the raw heredoc JSON bodies are searched separately (JSON carries no comments).
4. `file()` / `templatefile()` definitions are not read.
5. Pragma: `# security: allow-ecs-privileged` anywhere in the resource block.
6. Severity HIGH, rule `ecs-task-definition-privileged/privileged-container`, standards `["OWASP:A05", "CWE-250"]`.

## When NOT to flag

- `privileged = false`, a variable, or the word inside a comment.
- A deliberate Docker-in-Docker build agent, suppressed with the pragma.

## Tests

`test_ecs_privileged_*` in `tests/guards/test_ecs_task_definition_privileged.py`: jsonencode form, heredoc JSON, quoted JSON string, second container, false / variable silent, comment silent, similarly named keys silent, pragma, unrelated resource, `applies()` gate.

## Known bypasses

- `container_definitions = file("containers.json")` / `templatefile(...)`: the external file is not read.
- A module that builds the task definition.

## What this guard does NOT prove

A silent guard does not confirm the applied infrastructure matches the source (drift), or that a
resource provisioned outside Terraform is configured safely. This is a source-only check.

# Examples

```hcl
# Flags
resource "aws_ecs_task_definition" "t" {
  container_definitions = jsonencode([{ name = "a", image = "x", privileged = true }])
}

# Silent
resource "aws_ecs_task_definition" "t" {
  container_definitions = jsonencode([{ name = "a", image = "x", privileged = false }])
}
```

# Citations

[1] agentsec checklist item `6c-ecs-task-definition-privileged` (§6c)
[2] CWE-250
[3] OWASP:A05
