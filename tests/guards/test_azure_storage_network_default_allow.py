from __future__ import annotations

from agentsec.guards.azure_storage_network_default_allow import (
    AzureStorageNetworkDefaultAllowGuard,
)
from tests.guards._common import *  # noqa: F401,F403


def _run(tmp_path: Path, content: str) -> list[Finding]:
    (tmp_path / "storage.tf").write_text(content, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    return AzureStorageNetworkDefaultAllowGuard().run(tmp_path, profile)


def test_network_default_allow_flags_inline_network_rules(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        'resource "azurerm_storage_account" "app" {\n'
        '  name = "appstorage"\n'
        "  network_rules {\n"
        '    default_action = "Allow"\n'
        '    ip_rules       = ["203.0.113.0/24"]\n'
        "  }\n"
        "}\n",
    )
    assert [f.rule for f in findings] == ["azure-storage-network-default-allow/default-action-allow"]
    assert findings[0].severity == "medium"


def test_network_default_allow_flags_standalone_resource(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        'resource "azurerm_storage_account_network_rules" "app" {\n'
        "  storage_account_id = azurerm_storage_account.app.id\n"
        '  default_action     = "Allow"\n'
        "}\n",
    )
    assert len(findings) == 1


def test_network_default_allow_flags_after_nested_block(tmp_path: Path) -> None:
    # bypass: a nested block before default_action must not hide it
    findings = _run(
        tmp_path,
        'resource "azurerm_storage_account" "app" {\n'
        "  network_rules {\n"
        "    private_link_access {\n"
        "      endpoint_resource_id = azurerm_thing.main.id\n"
        "    }\n"
        '    default_action = "Allow"\n'
        "  }\n"
        "}\n",
    )
    assert len(findings) == 1


def test_network_default_allow_silent_when_deny(tmp_path: Path) -> None:
    assert (
        _run(
            tmp_path,
            'resource "azurerm_storage_account" "app" {\n'
            "  network_rules {\n"
            '    default_action = "Deny"\n'
            '    bypass         = ["AzureServices"]\n'
            "  }\n"
            "}\n",
        )
        == []
    )


def test_network_default_allow_silent_when_block_absent(tmp_path: Path) -> None:
    assert _run(tmp_path, 'resource "azurerm_storage_account" "app" {\n  name = "a"\n}\n') == []


def test_network_default_allow_silent_on_unrelated_default_action(tmp_path: Path) -> None:
    # `default_action = "Allow"` outside a network_rules block is not this guard's concern.
    assert (
        _run(
            tmp_path,
            'resource "azurerm_storage_account" "app" {\n'
            "  other_block {\n"
            '    default_action = "Allow"\n'
            "  }\n"
            "}\n",
        )
        == []
    )


def test_network_default_allow_pragma_silences(tmp_path: Path) -> None:
    assert (
        _run(
            tmp_path,
            'resource "azurerm_storage_account_network_rules" "app" {\n'
            "  # security: allow-azure-storage-network-default-allow\n"
            '  default_action = "Allow"\n'
            "}\n",
        )
        == []
    )


def test_network_default_allow_comment_is_not_a_finding(tmp_path: Path) -> None:
    assert (
        _run(
            tmp_path,
            'resource "azurerm_storage_account_network_rules" "app" {\n'
            '  # default_action = "Allow"\n'
            '  default_action = "Deny"\n'
            "}\n",
        )
        == []
    )


def test_network_default_allow_applies_gate() -> None:
    guard = AzureStorageNetworkDefaultAllowGuard()
    assert guard.applies(mkprofile(Path("/tmp"), features={"python"})) is False
    assert guard.applies(mkprofile(Path("/tmp"), features={"terraform"})) is True
