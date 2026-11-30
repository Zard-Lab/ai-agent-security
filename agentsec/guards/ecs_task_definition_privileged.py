"""Guard: Terraform ECS task definition with a privileged container (checklist §6c).

    resource "aws_ecs_task_definition" "agent" {
      family = "agent"
      container_definitions = jsonencode([{
        name       = "tool-runner"
        image      = "tool-runner:latest"
        privileged = true            # full host device access, near-root on the EC2 host
      }])
    }

A container with `privileged = true` runs with all Linux capabilities and access to the host's
devices. Anything that escapes the application inside it (a code-execution tool, a prompt-injected
shell step) owns the underlying container instance, and through its instance role, the cluster.
It does not apply to Fargate, which rejects the flag; its presence means an EC2-launch-type task.
CWE-250 (Execution with Unnecessary Privileges), OWASP:A05.

Mined from the AWS Foundational Security Best Practices Sentinel set's
`ecs-non-privileged-container-definitions`. Docker / Kubernetes privileged guards only read
Dockerfiles, compose files and manifests; none read Terraform.

Fires HIGH on an `aws_ecs_task_definition` whose `container_definitions` contains a literal
`privileged = true`, in the `jsonencode([...])` HCL form, a heredoc JSON document, or a quoted
JSON string (`"privileged": true`). `privileged = false`, a variable, and the word inside a
comment stay silent. `container_definitions = file(...)` / `templatefile(...)` is not read.

Suppress an audited case (a deliberate Docker-in-Docker build agent) with
`# security: allow-ecs-privileged` anywhere in the resource block.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    is_nonproduct_path,
    iter_files,
    iter_terraform_resources,
    pragma_present,
    read,
    rel,
    terraform_code_view,
)

# HCL map form `privileged = true`, JSON `"privileged": true`, and the escaped-quote JSON inside
# a quoted HCL string `\"privileged\": true`.
_PRIVILEGED_TRUE = re.compile(r'(?<![\w-])\\?"?privileged\\?"?\s*[:=]\s*"?true\b', re.IGNORECASE)
_HEREDOC = re.compile(r"=\s*<<-?\s*(?P<tag>\w+)[ \t]*\n(?P<body>.*?)\n[ \t]*(?P=tag)[ \t]*$",
                      re.DOTALL | re.MULTILINE)
_PRAGMA = re.compile(r"#\s*security:\s*allow-ecs-privileged")

_STANDARDS = ["OWASP:A05", "CWE-250"]


class EcsTaskDefinitionPrivilegedGuard(Guard):
    id = "ecs-task-definition-privileged"
    title = "ECS task definition runs a privileged container"
    area = "Cloud & IaC"

    canary_plant = CanaryPlant(
        files={
            "ecs_privileged.tf": (
                'resource "aws_ecs_task_definition" "privileged_canary" {\n'
                '  family = "privileged-canary"\n'
                "  container_definitions = jsonencode([{\n"
                '    name       = "tool-runner"\n'
                '    image      = "tool-runner:latest"\n'
                "    privileged = true\n"
                "  }])\n"
                "}\n"
            ),
        },
        expects=frozenset({"ecs-task-definition-privileged/privileged-container"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "terraform" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".tf",)):
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            out.extend(self._scan(root, f))
        return out

    def _scan(self, root: Path, f: Path) -> list[Finding]:
        out: list[Finding] = []
        for rtype, name, start, body in iter_terraform_resources(read(f)):
            if rtype != "aws_ecs_task_definition":
                continue
            raw = "\n".join(line for _, line in body)
            if pragma_present(_PRAGMA, raw, dialect="hcl"):
                continue
            # Comment-blanked view (heredoc bodies blanked too), plus the raw heredoc bodies:
            # a JSON document cannot carry a comment, so its body is read as written.
            hit = _PRIVILEGED_TRUE.search(terraform_code_view(raw))
            offset: int | None = hit.start() if hit else None
            if offset is None:
                for h in _HEREDOC.finditer(raw):
                    inner = _PRIVILEGED_TRUE.search(h.group("body"))
                    if inner is not None:
                        offset = h.start("body") + inner.start()
                        break
            if offset is None:
                continue
            line = start + raw.count("\n", 0, offset)
            out.append(
                Finding(
                    check_id=self.id,
                    severity="high",
                    title=self.title,
                    location=f"{rel(root, f)}:{line}",
                    message=(
                        f"`aws_ecs_task_definition.{name}` runs a container with "
                        "`privileged = true` — all Linux capabilities and host device access. "
                        "A code-execution bug inside it owns the container instance and its "
                        "instance role."
                    ),
                    remediation=(
                        "Remove `privileged` (or set it to `false`) and grant only the "
                        "specific `linuxParameters.capabilities.add` the workload needs. "
                        "Suppress an audited exception with "
                        "`# security: allow-ecs-privileged` anywhere in the resource block."
                    ),
                    rule="ecs-task-definition-privileged/privileged-container",
                    standards=list(_STANDARDS),
                )
            )
        return out
