from __future__ import annotations

from agentsec.guards.azure_storage_container_public_access import (
    AzureStorageContainerPublicAccessGuard,
)
from tests.guards._common import *  # noqa: F401,F403


def _run(tmp_path: Path, content: str, name: str = "storage.tf") -> list[Finding]:
    (tmp_path / name).write_text(content, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"terraform"}, python_dirs=["."])
    return AzureStorageContainerPublicAccessGuard().run(tmp_path, profile)


def _container(access: str, extra: str = "") -> str:
    return (
        'resource "azurerm_storage_container" "assets" {\n'
        '  name                  = "assets"\n'
        "  storage_account_name  = azurerm_storage_account.app.name\n"
        f"{access}{extra}"
        "}\n"
    )


def test_container_public_access_flags_blob(tmp_path: Path) -> None:
    findings = _run(tmp_path, _container('  container_access_type = "blob"\n'))
    assert [f.rule for f in findings] == ["azure-storage-container-public-access/public-access-type"]
    assert findings[0].severity == "high"


def test_container_public_access_flags_container(tmp_path: Path) -> None:
    findings = _run(tmp_path, _container('  container_access_type = "container"\n'))
    assert len(findings) == 1
    assert "listing" in findings[0].message


def test_container_public_access_silent_when_private(tmp_path: Path) -> None:
    assert _run(tmp_path, _container('  container_access_type = "private"\n')) == []


def test_container_public_access_silent_when_attribute_absent(tmp_path: Path) -> None:
    assert _run(tmp_path, _container("")) == []


def test_container_public_access_silent_on_variable(tmp_path: Path) -> None:
    assert _run(tmp_path, _container("  container_access_type = var.access\n")) == []


def test_container_public_access_comment_is_not_a_finding(tmp_path: Path) -> None:
    assert _run(tmp_path, _container('  # container_access_type = "blob"\n')) == []


def test_container_public_access_pragma_silences(tmp_path: Path) -> None:
    content = _container(
        '  container_access_type = "blob"\n',
        "  # security: allow-azure-storage-container-public-access\n",
    )
    assert _run(tmp_path, content) == []


def test_container_public_access_downgrades_when_account_blocks_public(tmp_path: Path) -> None:
    content = (
        'resource "azurerm_storage_account" "app" {\n'
        '  name                            = "appstorage"\n'
        "  allow_nested_items_to_be_public = false\n"
        "}\n"
    ) + _container('  container_access_type = "blob"\n')
    findings = _run(tmp_path, content)
    assert len(findings) == 1
    assert findings[0].severity == "medium"


def test_container_public_access_account_in_other_file_still_downgrades(tmp_path: Path) -> None:
    (tmp_path / "account.tf").write_text(
        'resource "azurerm_storage_account" "app" {\n'
        "  allow_nested_items_to_be_public = false\n"
        "}\n",
        encoding="utf-8",
    )
    findings = _run(tmp_path, _container('  container_access_type = "blob"\n'), "container.tf")
    assert [f.severity for f in findings] == ["medium"]


def test_container_public_access_other_account_does_not_downgrade(tmp_path: Path) -> None:
    content = (
        'resource "azurerm_storage_account" "other" {\n'
        "  allow_nested_items_to_be_public = false\n"
        "}\n"
    ) + _container('  container_access_type = "blob"\n')
    assert [f.severity for f in _run(tmp_path, content)] == ["high"]


def test_container_public_access_account_allowing_public_stays_high(tmp_path: Path) -> None:
    content = (
        'resource "azurerm_storage_account" "app" {\n'
        "  allow_nested_items_to_be_public = true\n"
        "}\n"
    ) + _container('  container_access_type = "container"\n')
    assert [f.severity for f in _run(tmp_path, content)] == ["high"]


def test_container_public_access_applies_gate() -> None:
    guard = AzureStorageContainerPublicAccessGuard()
    assert guard.applies(mkprofile(Path("/tmp"), features={"python"})) is False
    assert guard.applies(mkprofile(Path("/tmp"), features={"terraform"})) is True
