"""Tests for the compose-dangerous-host-device guard (§6c)."""
from __future__ import annotations

import pytest

from agentsec.guards.compose_dangerous_host_device import ComposeDangerousHostDeviceGuard
from tests.guards._common import *  # noqa: F401,F403

_RULE = "compose-dangerous-host-device/dangerous-device"


def _run(tmp_path: Path, body: str, name: str = "docker-compose.yml"):
    (tmp_path / name).write_text(body, encoding="utf-8")
    return ComposeDangerousHostDeviceGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))


def _svc(extra: str) -> str:
    return "services:\n  app:\n    image: alpine:3\n" + extra


@pytest.mark.parametrize("dev", [
    "/dev/sda:/dev/xvda", "/dev/sda:/dev/xvda:rwm", "/dev/nvme0n1:/disk", "/dev/vdb:/d", "/dev/xvdf:/d",
    "/dev/mmcblk0:/d", "/dev/md0:/d", "/dev/dm-0:/d", "/dev/mapper/vg-root:/d", "/dev/disk/by-id/x:/d",
    "/dev/loop0:/d", "/dev/zfs:/dev/zfs", "/dev/kmsg:/dev/kmsg", "/dev:/dev", "/dev/mem:/dev/mem",
    "//dev/./sda:/d",  # path-normalisation bypass
    "/dev/sdaa:/d", "/dev/sda1:/d", "/dev/nvme0n1p2:/d",
])
def test_dangerous_device_fires(tmp_path: Path, dev: str) -> None:
    findings = _run(tmp_path, _svc(f'    devices:\n      - "{dev}"\n'))
    assert [f.rule for f in findings] == [_RULE]
    assert findings[0].severity == "high"


def test_long_form_source_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, _svc("    devices:\n      - source: /dev/sdb\n        target: /dev/x\n"))
    assert len(findings) == 1


def test_flow_list_fires(tmp_path: Path) -> None:
    assert len(_run(tmp_path, _svc("    devices: [/dev/sda:/dev/sda, /dev/dri:/dev/dri]\n"))) == 1


@pytest.mark.parametrize("rule", ["b 8:* rwm", "b 8:0 r", "a *:* rwm", "c *:* rw"])
def test_cgroup_rule_fires(tmp_path: Path, rule: str) -> None:
    findings = _run(tmp_path, _svc(f"    device_cgroup_rules:\n      - '{rule}'\n"))
    assert [f.rule for f in findings] == [_RULE]


def test_cgroup_rule_flow_fires(tmp_path: Path) -> None:
    assert len(_run(tmp_path, _svc("    device_cgroup_rules: ['c 1:3 mr', 'b 8:* rwm']\n"))) == 1


# FP bait

@pytest.mark.parametrize("dev", [
    "/dev/dri:/dev/dri", "/dev/snd:/dev/snd", "/dev/net/tun:/dev/net/tun", "/dev/null:/dev/null",
    "/dev/fuse:/dev/fuse", "/dev/ttyUSB0:/dev/ttyUSB0", "/dev/sda1x:/d", "/dev/sd:/d",
    "/dev/disks:/d", "nvidia.com/gpu=all",
])
def test_ordinary_device_silent(tmp_path: Path, dev: str) -> None:
    assert _run(tmp_path, _svc(f'    devices:\n      - "{dev}"\n')) == []


def test_no_read_write_permission_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, _svc("    devices:\n      - /dev/sda:/dev/sda:m\n")) == []
    assert _run(tmp_path, _svc("    device_cgroup_rules:\n      - 'b 8:* m'\n")) == []


def test_char_device_specific_cgroup_rule_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, _svc("    device_cgroup_rules:\n      - 'c 189:* rwm'\n")) == []


def test_comment_and_other_key_silent(tmp_path: Path) -> None:
    body = _svc("    # devices:\n    #   - /dev/sda:/dev/sda\n    labels:\n      - /dev/sda:x\n")
    assert _run(tmp_path, body) == []


def test_pragma_silences(tmp_path: Path) -> None:
    body = "# security: allow-dangerous-host-device\n" + _svc("    devices:\n      - /dev/sda:/d\n")
    assert _run(tmp_path, body) == []


def test_two_services_each_reported(tmp_path: Path) -> None:
    body = (
        "services:\n  a:\n    devices:\n      - /dev/sda:/d\n"
        "  b:\n    devices:\n      - /dev/dri:/dev/dri\n      - /dev/loop0:/l\n"
    )
    assert len(_run(tmp_path, body)) == 2


def test_applies_gate() -> None:
    g = ComposeDangerousHostDeviceGuard()
    assert g.applies(mkprofile(Path("."), features={"docker"})) is True
    assert g.applies(mkprofile(Path("."), features=set())) is False


@pytest.mark.parametrize("name", ["compose.yaml", "compose.yml", "compose.prod.yaml"])
def test_compose_spec_file_names_fire(tmp_path: Path, name: str) -> None:
    # #1195: `compose.yaml` is the Compose spec's preferred name; a `docker-compose*` glob missed it.
    assert [f.rule for f in _run(tmp_path, _svc("    devices:\n      - /dev/sda:/dev/xvda\n"), name)] == [_RULE]


@pytest.mark.parametrize("name", ["compose.dev.yaml", "docker-compose.dev.yml", "k8s-deploy.yaml"])
def test_dev_and_non_compose_yaml_silent(tmp_path: Path, name: str) -> None:
    # The widening must not pull in local-development compose files or YAML that is not compose.
    assert _run(tmp_path, _svc("    devices:\n      - /dev/sda:/dev/xvda\n"), name) == []
