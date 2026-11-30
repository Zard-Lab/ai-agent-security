from __future__ import annotations

from agentsec.guards.gcp_compute_instance_insecure_settings import (
    GcpComputeInstanceInsecureSettingsGuard,
)
from tests.guards._common import *  # noqa: F401,F403

_P = "gcp-compute-instance-insecure-settings/"


def _run(tmp_path: Path, body: str, rtype: str = "google_compute_instance") -> list[Finding]:
    (tmp_path / "vm.tf").write_text(
        f'resource "{rtype}" "web" {{\n  name = "web"\n{body}}}\n', encoding="utf-8"
    )
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    return GcpComputeInstanceInsecureSettingsGuard().run(tmp_path, profile)


def test_gcp_compute_flags_ip_forwarding(tmp_path: Path) -> None:
    findings = _run(tmp_path, "  can_ip_forward = true\n")
    assert [f.rule for f in findings] == [_P + "ip-forwarding"]
    assert findings[0].severity == "medium"


def test_gcp_compute_flags_serial_port_variants(tmp_path: Path) -> None:
    for val in ('"true"', '"TRUE"', '"1"', "true"):
        findings = _run(tmp_path, f"  metadata = {{\n    serial-port-enable = {val}\n  }}\n")
        assert [f.rule for f in findings] == [_P + "serial-port-enabled"], val


def test_gcp_compute_flags_quoted_keys_and_colon_form(tmp_path: Path) -> None:
    # bypass: quoted map keys and `:` separators are the same map entry
    findings = _run(tmp_path, '  metadata = {\n    "enable-oslogin" : "FALSE"\n  }\n')
    assert [f.rule for f in findings] == [_P + "oslogin-disabled"]


def test_gcp_compute_flags_block_project_ssh_keys_false(tmp_path: Path) -> None:
    findings = _run(tmp_path, '  metadata = {\n    block-project-ssh-keys = "false"\n  }\n')
    assert [f.rule for f in findings] == [_P + "project-ssh-keys-allowed"]


def test_gcp_compute_flags_instance_template_and_multiple_settings(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        "  can_ip_forward = true\n"
        '  metadata = {\n    enable-oslogin = "false"\n    serial-port-enable = "true"\n  }\n',
        rtype="google_compute_instance_template",
    )
    assert {f.rule for f in findings} == {
        _P + "ip-forwarding",
        _P + "oslogin-disabled",
        _P + "serial-port-enabled",
    }


def test_gcp_compute_silent_on_secure_values(tmp_path: Path) -> None:
    body = (
        "  can_ip_forward = false\n"
        "  metadata = {\n"
        '    serial-port-enable     = "false"\n'
        '    enable-oslogin         = "true"\n'
        '    block-project-ssh-keys = "true"\n'
        "  }\n"
    )
    assert _run(tmp_path, body) == []


def test_gcp_compute_silent_when_settings_absent(tmp_path: Path) -> None:
    assert _run(tmp_path, '  machine_type = "e2-medium"\n') == []


def test_gcp_compute_silent_on_variable_and_comment(tmp_path: Path) -> None:
    body = "  can_ip_forward = var.forward\n  # can_ip_forward = true\n"
    assert _run(tmp_path, body) == []


def test_gcp_compute_silent_on_other_resource(tmp_path: Path) -> None:
    assert _run(tmp_path, "  can_ip_forward = true\n", rtype="google_compute_disk") == []


def test_gcp_compute_pragma_silences(tmp_path: Path) -> None:
    body = "  # security: allow-gcp-compute-insecure-settings\n  can_ip_forward = true\n"
    assert _run(tmp_path, body) == []


def test_gcp_compute_applies_gate() -> None:
    guard = GcpComputeInstanceInsecureSettingsGuard()
    assert guard.applies(mkprofile(Path("/tmp"), features={"python"})) is False
    assert guard.applies(mkprofile(Path("/tmp"), features={"terraform"})) is True
