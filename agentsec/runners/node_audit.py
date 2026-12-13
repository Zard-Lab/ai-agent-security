"""npm / pnpm audit — frontend dependency CVEs + registry-signature verification.

Two scans, both fed through one `parse()`:
- `audit --json` — dependency CVEs. Handles both shapes: npm v7 `.vulnerabilities`
  map and the pnpm / npm-v6 `.advisories` map (ported from the donor's parse_npm_audit).
- `audit signatures --json` (npm only) — verifies each installed package's registry
  signature against the maintainer key, catching registry-compromise / typosquat
  tarballs the CVE feed alone misses. Output shape `{"invalid": [...], "missing": [...]}`.

`invoke()` joins the two raw outputs with a record separator; `parse()` splits and
routes each chunk by its shape, so passing a single CVE blob still parses (back-compat).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity, normalize_severity

from .base import (
    NPM_REGISTRY_ARG,
    Runner,
    ScannerExecError,
    as_list,
    exec_capture_or_raise,
    npm_config_isolation,
)

# Keeps pnpm from loading the repo's `.pnpmfile.cjs` (#1221). The `--config.` form, because `pnpm audit`
# rejects `--ignore-pnpmfile` as an unknown option (pnpm 9.15.9 and 10.11.0). npm gets nothing: it
# does not read the key and warns about it. It also beats a repo `pnpm-workspace.yaml` that sets
# `pnpmfile: evil.cjs` and/or `ignorePnpmfile: false` (measured, #1255 review: no marker on pnpm 9.15.9,
# 10.11.0, 10.34.9, 11.29.0 and 12.28.0, where each of those files ran without the flag).
PNPM_IGNORE_PNPMFILE_ARG = "--config.ignore-pnpmfile=true"
# Keeps a repo's `"packageManager": "pnpm@X"` (or `devEngines.packageManager`) from choosing the pnpm
# binary that runs: without these, pnpm downloads version X and runs the audit under it (#1255
# review). Measured with a pin to a version that is not installed: pnpm 10.11.0 and 10.34.9 switch
# unless `manage-package-manager-versions=false`; pnpm 11.29.0 and 12.28.0 switch even with that,
# unless `pm-on-fail=ignore`. Each flag also beat the same key set to the opposite value in a repo
# `.npmrc` or `pnpm-workspace.yaml` (10.x measured). pnpm 9.15.9 never switches and accepts both
# keys silently (same 4 advisories, empty stderr), so both are always passed.
PNPM_PIN_VERSION_ARGS = ("--config.manage-package-manager-versions=false", "--config.pm-on-fail=ignore")
# The same pin through corepack: when `pnpm` on PATH is a corepack shim, corepack reads
# `packageManager` itself, downloads that version and runs it before pnpm sees any flag. Measured
# (corepack 0.37.0): `COREPACK_ENABLE_PROJECT_SPEC=0` makes it run its own known-good pnpm instead,
# for a pin to a real version and to a missing one. `COREPACK_ENV_FILE=0` stops corepack loading the
# repo's `.corepack.env`, which can set any `COREPACK_*` key the process environment leaves unset
# (corepack 0.37.0 source, `loadEnvFileIfExists`); no hostile key was reproduced end to end, so that
# one is defence in depth. Both reach npm calls too: corepack's npm shim (opt-in) reads the same
# field; npm under corepack was not measured. The scanner environment allowlist already drops an
# operator's own `COREPACK_*` variables, so these are set, never inherited.
COREPACK_PIN_ENV = {"COREPACK_ENABLE_PROJECT_SPEC": "0", "COREPACK_ENV_FILE": "0"}
# Joins the CVE-audit and signatures-audit JSON blobs in one invoke() return.
_SEP = "\n\x1e\n"


def _json_error(out: str) -> str | None:
    """The failure npm/pnpm report under `--json`, or None for a real report.

    A failed audit (registry unreachable, auth refused, bad lockfile) still prints a JSON body on stdout
    with rc 1, so `exec_capture_or_raise` does not raise and the body used to parse as zero advisories.
    Measured on npm 11.19.0 with an unreachable registry: `{"message": "request to ... failed, reason:
    getaddrinfo EAI_AGAIN ...", "error": {"summary": "", "detail": ""}}` (#1223 review M2)."""
    try:
        data: Any = json.loads(out) if out.strip() else None
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("error"), dict):
        return None
    err: dict[str, Any] = data["error"]
    parts = [str(x) for x in (err.get("code"), err.get("summary"), data.get("message"), err.get("detail")) if x]
    return "; ".join(parts)[:300] or "reported an error"


class NodeAuditRunner(Runner):
    id = "node-audit"
    area = "Dependencies"
    binary = "npm"
    install_hint = "npm / pnpm (ships with Node)"
    tier_required = 1  # `npm/pnpm audit` posts your dependency tree to the registry advisory API
    egress_dest = "npm registry"
    egress_sends = "your dependency tree"
    deterministic = False  # live: `npm audit` queries the registry advisory DB
    # Declared, not inherited (#1231). Measured (#1221, pnpm 9.15.9 and 10.11.0): `pnpm audit` require()s
    # the repo's `.pnpmfile.cjs` at config load, so its top-level code ran under this runner. The pnpm
    # argv carries `PNPM_IGNORE_PNPMFILE_ARG`, which stopped it on both versions (and beat a repo
    # `.npmrc` setting `ignore-pnpmfile=false` / `pnpmfile=...`). npm 11.19.0 ran neither a repo `.npmrc`
    # `node-options` nor a `preaudit` script. A repo's `packageManager` pin no longer picks the pnpm
    # binary either (`PNPM_PIN_VERSION_ARGS`, `COREPACK_PIN_ENV`; #1255 review).
    executes_repo_code = False

    def applies(self, profile: StackProfile) -> bool:
        return "frontend" in profile.features

    def binary_name(self, profile: StackProfile) -> str:
        return "pnpm" if "pnpm" in profile.package_managers else "npm"

    def invoke(self, root: Path, profile: StackProfile) -> str:
        fe = root / profile.frontend_dir if profile.frontend_dir else root
        tool = self.binary_name(profile)
        with npm_config_isolation() as iso:
            return self._audit(tool, fe, {**iso, **COREPACK_PIN_ENV})

    def _audit(self, tool: str, fe: Path, iso: dict[str, str]) -> str:
        args = [tool, "audit", "--json", NPM_REGISTRY_ARG]
        if tool == "pnpm":
            args += [PNPM_IGNORE_PNPMFILE_ARG, *PNPM_PIN_VERSION_ARGS]
        _, cve, _ = exec_capture_or_raise(args, cwd=fe, env_extra=iso)
        if (why := _json_error(cve)) is not None:
            raise ScannerExecError(f"{tool} audit: {why}")
        parts = [cve or "{}"]
        # `audit signatures` is npm-only; pnpm has no equivalent subcommand.
        if tool == "npm":
            # Secondary check: a signatures launch failure must not erase the CVE
            # results already gathered above (#432 review); the primary audit call
            # still raises so a scanner that never ran is recorded, not "clean".
            try:
                _, sig, _ = exec_capture_or_raise(
                    [tool, "audit", "signatures", "--json", NPM_REGISTRY_ARG], cwd=fe, env_extra=iso
                )
            except ScannerExecError as e:
                # ...but it must not vanish silently either. This is the registry-compromise /
                # typosquat check; swallowing its failure left the run indistinguishable from
                # one where every signature verified (#432 review).
                self.note_partial_failure(f"npm audit signatures: {e}")
                sig = ""
            if (why := _json_error(sig)) is not None:
                self.note_partial_failure(f"npm audit signatures: {why}")
                sig = ""
            if sig:
                parts.append(sig)
        return _SEP.join(parts)

    def parse(self, raw: str) -> list[Finding]:
        out: list[Finding] = []
        for chunk in raw.split(_SEP):
            chunk = chunk.strip()
            if not chunk:
                continue
            try:
                data = json.loads(chunk)
            except json.JSONDecodeError:
                continue
            if not isinstance(data, dict):
                continue
            if "invalid" in data or "missing" in data:
                out.extend(self._parse_signatures(data))
            else:
                out.extend(self._parse_cve(data))
        return out

    def _parse_signatures(self, data: dict[str, Any]) -> list[Finding]:
        out: list[Finding] = []
        for entry in as_list(data.get("invalid")):
            if not isinstance(entry, dict):
                continue
            pkg = str(entry.get("name") or "?")
            ver = str(entry.get("version") or "")
            out.append(Finding(
                check_id=self.id, severity="high",
                title=f"Invalid package signature: {pkg}",
                location=f"{pkg}@{ver}" if ver else pkg,
                message="registry signature invalid — package may have been tampered with",
                remediation="Verify the package source and pin/rotate to a known-good version.",
                rule="node-audit/signature", standards=["OWASP:A08", "OWASP-LLM:LLM03"],
            ))
        for entry in as_list(data.get("missing")):
            if not isinstance(entry, dict):
                continue
            pkg = str(entry.get("name") or "?")
            ver = str(entry.get("version") or "")
            out.append(Finding(
                check_id=self.id, severity="medium",
                title=f"Missing package signature: {pkg}",
                location=f"{pkg}@{ver}" if ver else pkg,
                message="registry published no signature for this package — publisher unverifiable",
                remediation="Prefer registry-signed packages; review the supply-chain risk.",
                rule="node-audit/signature-missing", standards=["OWASP:A08", "OWASP-LLM:LLM03"],
            ))
        return out

    def _parse_cve(self, data: dict[str, Any]) -> list[Finding]:
        out: list[Finding] = []
        advisories = data.get("advisories")
        if isinstance(advisories, dict) and advisories:
            for adv in advisories.values():
                if not isinstance(adv, dict):
                    continue
                out.append(self._finding(
                    sev=normalize_severity(adv.get("severity")),
                    ident=str(adv.get("github_advisory_id") or adv.get("id") or "?"),
                    pkg=str(adv.get("module_name") or "?"),
                    title=str(adv.get("title") or ""),
                    fixed=str(adv.get("patched_versions") or ""),
                    url=str(adv.get("url") or ""),
                ))
            return out
        vulns = data.get("vulnerabilities")
        if isinstance(vulns, dict):
            for name, entry in vulns.items():
                if not isinstance(entry, dict):
                    continue
                via = as_list(entry.get("via"))
                adv = next((v for v in via if isinstance(v, dict)), None)
                # an npm-v7 via-advisory dict may lack "title" — str(None) rendered
                # "lodash: None" (#420), so fall back before stringifying
                title = str(adv.get("title") or "Vulnerable dependency") if adv else "Vulnerable dependency"
                url = str(adv.get("url")) if adv and adv.get("url") else ""
                fa = entry.get("fixAvailable")
                fixed = str(fa.get("version")) if isinstance(fa, dict) else ("available" if fa else "")
                out.append(self._finding(
                    sev=normalize_severity(entry.get("severity")),
                    ident=str(name), pkg=str(name), title=title, fixed=fixed, url=url,
                ))
        return out

    def _finding(self, sev: Severity, ident: str, pkg: str, title: str, fixed: str, url: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity=sev,
            title=f"Vulnerable npm dependency: {pkg}",
            location=pkg,
            message=f"{ident}: {title}"[:200],
            remediation=f"Upgrade to {fixed}" if fixed else "No fix available",
            url=url,
            rule=ident,
            standards=["OWASP:A06", "OWASP-LLM:LLM03"],
        )
