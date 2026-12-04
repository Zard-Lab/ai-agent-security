---
type: Research
title: AI-Driven Attack Frameworks in Real Intrusions: Exposure Classes and agentsec Coverage
description: What public threat reporting says about LLM-driven attack frameworks used in real intrusions, which exposure classes those intrusions relied on (mostly exposure, credentials and ordinary application flaws, with no novel exploits or CVEs), and how each class maps to agentsec guards today, the static gaps, and what agentsec deliberately does not do.
tags: [research, threat-intel, agentic, exposure, credentials, coverage, gaps]
timestamp: "2026-12-03T00:00:00Z"
captured: 2026-12-03
source: Public vendor and government reporting, November 2026 (listed under Sources); cross-referenced against agentsec/checklist/checklist.json and agentsec/guards/
---

# AI-Driven Attack Frameworks in Real Intrusions: Exposure Classes and agentsec Coverage

## What it is and why it matters

Public reporting from November 2026 describes an open-source, LLM-driven autonomous penetration-testing
framework (named ARTEX in the reports) that threat actors reused in real intrusions within a few months of
its release. Several vendors describe it as one member of a wider family of agentic frameworks rather than a
one-off. The reported lesson is not a new technique. The intrusions used **no novel exploits or CVEs**:
they relied on exposure, valid credentials and ordinary application flaws, and the framework made the
tedious part (finding, enumerating and chaining that exposure) cheap and fast. That makes the relevant
defence a hygiene problem that a static auditor can see before an attacker does, and it argues for covering
exposure classes rather than any one tool's signatures, since forks and sibling frameworks change names and
strings quickly.

Attributions, host counts, first-use dates and the model vendors named differ between sources (reported
exposed-host counts range from about 600 to over 1,600, and some reports go higher). All of these are vendor
claims and nothing on this page depends on them.

## Exposure classes seen in the reporting

The classes below come from the FBI advisory's initial-access list and mitigations, and from the reconnaissance
and credential stages described by Microsoft, Google and Unit 42. The ordering follows the reported attack
sequence: attack map, then credentials, then identity, then blast radius.

### Reconnaissance (the attack map)

The Microsoft report describes the framework's web reconnaissance fetching "JavaScript bundles, source
maps, runtime configuration files, and API documentation to extract routes" before attacking an
application. These show up as **reconnaissance**, not as the
way in: they tell the attacker where to look and which admin routes exist, and the actual entry still comes
from one of the weaknesses in the next section.

### Initial access (FBI FLASH-20261113-001)

The advisory's initial-access list is mostly ordinary, well-known weaknesses (it also lists abuse of
cross-tenant cloud trust and of third-party vendor credentials, which are out of scope here):

- unsigned SAML assertions
- XML external entity injection (XXE)
- anonymous file upload
- server-side request forgery (SSRF)
- hardcoded administrator passwords inside single-page-app JavaScript bundles
- missing authentication on web APIs
- command injection
- insecure direct object reference (IDOR)
- weak administrator credentials
- server-side template injection (SSTI)
- SQL injection
- authentication bypass
- stolen VPN configurations

### Credentials, persistence and blast radius

- Valid secrets found in public repositories, configuration, environment files, and infrastructure-as-code
  (IaC) and CI/CD definitions, then used against cloud tenants. Reports describe pivots from a leaked
  credential to privileged cloud access in minutes to hours.
- Kudu/SCM publishing endpoints and basic publishing authentication left enabled on Azure web apps. The FBI
  mitigations call for keeping these on trusted networks and disabling basic publishing auth where unneeded.
- Web shells placed through upload flaws, then database extraction and outbound transfer to webhook endpoints.
- Management and administration interfaces reachable from the internet, and a single identity or secret with
  wide reach across a cloud subscription.

## Mapping to agentsec coverage

Verified against the guards shipped when this page was written and the checklist registry. Only guards that exist are named.
"Partial" means the guard covers part of the stack or form of the class, as noted.

| Class | Guards today | Coverage |
|---|---|---|
| Public API docs (recon) | `api-docs-exposed` | Partial: FastAPI only |
| Source maps (recon) | `vite-sourcemap-prod` | Partial: Vite only |
| Secrets or config shipped to browsers | `vite-client-secret`, `next-public-client-secret`, `client-side-secret-literal` | Partial: provider-prefixed literals and public-prefix env vars; no check of served runtime-config scripts |
| Hardcoded admin password in SPA bundle | `client-side-auth-decision` | Partial: credential-comparison form in source only; committed or served bundles are not read |
| Unsigned SAML assertions | none | Gap |
| XXE | `xxe-safe`, `js-xxe-unsafe-parsing`, `java-xxe-unsafe-parsing` | Covered for Python, JavaScript, Java |
| SSRF | `ssrf-general`, `js-ssrf`, `java-ssrf`, plus the bypass-variant guards | Covered for Python, JavaScript, Java |
| Command injection | `command-injection`, `js-command-injection`, `java-command-injection` | Covered for those languages |
| SQL injection | `sqlalchemy-text-parameterized`, `js-sql-injection`, `java-sql-injection`, `go-sql-injection`, `php-sql-injection`, `ruby-sql-injection` | Covered across several languages |
| SSTI | `ssti` | Partial: Python only |
| IDOR | `bola`, `graphql-mutation-idor` | Partial: `bola` is FastAPI-oriented |
| Anonymous file upload | `unrestricted-file-upload` | Partial: FastAPI/Python only |
| Missing authentication on APIs | `next-api-route-auth-missing`, `auth-dependency-not-applied` | Partial: Next.js and FastAPI |
| Weak or default admin credentials | `default-service-credential`, `litellm-proxy-config` | Partial: a table of known services, not generic |
| Admin flag set through request fields | `mass-assignment`, `privileged-field-assignment` | Partial: stack coverage varies |
| Recovery, registration and rate limiting | `auth-rate-limit-absent` | Partial: FastAPI; no check specific to reset or recovery flows |
| Secrets in repos, env files, IaC | `hardcoded-llm-provider-key`, `terraform-hardcoded-secret-literal`, `env-file-not-gitignored`, `ci-secret-env-unscoped`, `actions-job-all-secrets` | Partial: provider keys are Python and Go only; the CI guards concern secret scoping rather than embedded values |
| Published management ports | `compose-db-port-exposed`, `k8s-dashboard-deployed` | Partial: databases and the Kubernetes dashboard; not other consoles |
| Egress restriction | `dns-egress-allowlist` | Partial: DNS egress only |
| Stolen VPN configs and credential-bearing exports | none | Gap |
| Kudu/SCM and basic publishing auth | none | Gap |
| Over-broad cloud identity (one secret reading every vault) | none | Gap |

## Gaps

Static gaps visible from the table, none of which require observing traffic:

- Unsigned or unvalidated SAML assertions in the common SAML libraries.
- Source-map and API-docs exposure beyond Vite and FastAPI (other bundlers and web frameworks).
- Runtime-config scripts and committed or served bundles that carry secrets or admin credentials.
- Azure App Service SCM/Kudu exposure and basic publishing authentication in IaC.
- Credential-bearing artifacts committed to a repository (VPN client configs, state and export files).
- IaC role assignments and app credentials that give one identity broad reach.
- Upload, SSTI, IDOR and API-authentication checks outside the frameworks listed above.
- Reset and recovery flows (enumeration, per-account throttling, token lifetime).

Recon items are lower value on their own than they look, because the reporting says the entry point is the
ordinary flaw and recon only speeds up finding it. Any guard added here needs a production signal and
calibration, since development configurations legitimately enable API docs and source maps.

## What agentsec deliberately does not do

- **No runtime or real-time detection** of the framework or any similar one. agentsec is a static audit of a
  repository; request bursts, timing, failed sign-in volume and identity telemetry belong to other tooling.
- **No hunting for the framework's user agents, IP addresses or branded strings.** Reporting disagrees on
  whether such markers are even present in the open-source tree, and forks change them. Coverage is by
  exposure class, not by tool signature.
- **No probing of third-party systems.** Anything that touches a live target stays behind an explicit
  ownership precondition on the operator's own system.
- No operational attack guidance: this page records mechanism at the level a defender needs.

## Sources

All figures and attributions below are the publishers' own claims; where they disagree (host counts, dates,
actors, model vendors) the disagreement is noted above rather than resolved.

- Microsoft Security Blog, 2026-11-25, "What defenders need to know" about the agentic AI framework threat
  actors abuse: https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- Palo Alto Networks Unit 42, ARTEX and AI-powered red-teaming tools:
  https://unit42.paloaltonetworks.com/artex-and-ai-powered-red-teaming-tools/
- AhnLab ASEC: https://asec.ahnlab.com/en/95845/
- Help Net Security, 2026-11-09:
  https://www.helpnetsecurity.com/2026/11/09/artex-goes-from-pentesting-tool-to-attacker-staple-in-three-months/
- FBI FLASH-20261113-001 (TLP:CLEAR), 2026-11-13, "Threat Overview of ARTEX Autonomous Penetration Testing
  Framework": initial-access list and mitigations, including the Kudu/SCM and basic publishing
  authentication guidance: https://www.ic3.gov/csa/2026/261113.pdf
- Google Threat Intelligence Group and Mandiant, 2026-10-30, "ARTEX and Friends: Enter Agentic Offensive
  Frameworks": https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks
- Google Threat Intelligence Group, 2026-11-16, "GTIG AI Threat Tracker: Agentic Threat Activity Crosses a
  Significant Threshold", related frameworks seen in intrusions and in experimentation:
  https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold
