from __future__ import annotations

from agentsec.findings import Finding, _is_review_finding
from agentsec.guards.azure_appservice_basic_publishing_auth import (
    AzureAppserviceBasicPublishingAuthGuard,
)
from tests.guards._common import *  # noqa: F401,F403

_EXPLICIT = "azure-appservice-basic-publishing-auth/explicit-enabled"
_DEFAULT = "azure-appservice-basic-publishing-auth/default-enabled"


def _run(tmp_path: Path, name: str, text: str) -> list[Finding]:
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"terraform", "arm", "bicep"}, python_dirs=["."])
    return AzureAppserviceBasicPublishingAuthGuard().run(tmp_path, profile)


def _arm(allow: str, rtype: str = "Microsoft.Web/sites/basicPublishingCredentialsPolicies") -> str:
    return (
        '{"resources": [{"type": "' + rtype + '", "name": "site/scm", '
        '"properties": {"allow": ' + allow + "}}]}"
    )


# --- ARM JSON ----------------------------------------------------------------------------------
def test_arm_allow_true_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, "t.json", _arm("true"))
    assert [f.rule for f in findings] == [_EXPLICIT]
    assert findings[0].severity == "medium"
    assert not _is_review_finding(findings[0])


def test_arm_nested_inline_child_fires(tmp_path: Path) -> None:
    text = (
        '{"resources": [{"type": "Microsoft.Web/sites", "name": "site", "resources": ['
        '{"type": "basicPublishingCredentialsPolicies", "name": "ftp", '
        '"properties": {"allow": true}}]}]}'
    )
    assert [f.rule for f in _run(tmp_path, "t.json", text)] == [_EXPLICIT]


def test_arm_allow_false_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "t.json", _arm("false")) == []


def test_arm_absent_child_resource_silent(tmp_path: Path) -> None:
    text = '{"resources": [{"type": "Microsoft.Web/sites", "name": "site", "properties": {}}]}'
    assert _run(tmp_path, "t.json", text) == []


def test_arm_parameter_expression_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "t.json", _arm('"[parameters(\'allowScm\')]"')) == []


def test_arm_other_resource_type_with_allow_true_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "t.json", _arm("true", "Microsoft.Web/sites/config")) == []


def test_arm_nonproduct_path_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "tests/t.json", _arm("true")) == []


# --- Bicep -------------------------------------------------------------------------------------
_BICEP = (
    "resource {sym} 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2022-09-01' = {{\n"
    "  parent: site\n"
    "  name: 'scm'\n"
    "  properties: {{\n"
    "    {line}\n"
    "  }}\n"
    "}}\n"
)


def test_bicep_allow_true_fires_with_aliased_symbol(tmp_path: Path) -> None:
    findings = _run(tmp_path, "main.bicep", _BICEP.format(sym="kuduAuth", line="allow: true"))
    assert [f.rule for f in findings] == [_EXPLICIT]
    assert findings[0].location == "main.bicep:1"
    assert "kuduAuth" in findings[0].message


def test_bicep_one_line_properties_fires(tmp_path: Path) -> None:
    text = (
        "resource s 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2022-09-01' = {\n"
        "  name: 'ftp'\n  properties: { allow: true }\n}\n"
    )
    assert [f.rule for f in _run(tmp_path, "main.bicep", text)] == [_EXPLICIT]


def test_bicep_allow_false_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "main.bicep", _BICEP.format(sym="scm", line="allow: false")) == []


def test_bicep_commented_allow_true_silent(tmp_path: Path) -> None:
    text = _BICEP.format(sym="scm", line="allow: false // was allow: true")
    assert _run(tmp_path, "main.bicep", text) == []
    text = _BICEP.format(sym="scm", line="// allow: true\n    allow: false")
    assert _run(tmp_path, "main.bicep", text) == []


def test_bicep_param_reference_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "main.bicep", _BICEP.format(sym="scm", line="allow: enableScm")) == []


def test_bicep_other_type_silent(tmp_path: Path) -> None:
    text = (
        "resource s 'Microsoft.Web/sites/config@2022-09-01' = {\n"
        "  name: 'web'\n  properties: { allow: true }\n}\n"
    )
    assert _run(tmp_path, "main.bicep", text) == []


# --- Terraform ---------------------------------------------------------------------------------
def _tf(rtype: str, body: str) -> str:
    return f'resource "{rtype}" "app" {{\n  name = "app"\n{body}\n}}\n'


def test_tf_explicit_true_fires_medium_for_each_app_type(tmp_path: Path) -> None:
    for rtype in (
        "azurerm_linux_web_app",
        "azurerm_windows_web_app",
        "azurerm_linux_function_app",
        "azurerm_windows_function_app",
    ):
        body = (
            "  ftp_publish_basic_authentication_enabled = true\n"
            "  webdeploy_publish_basic_authentication_enabled = false"
        )
        findings = _run(tmp_path, "main.tf", _tf(rtype, body))
        assert [f.rule for f in findings] == [_EXPLICIT], rtype
        assert findings[0].severity == "medium"
        assert "ftp_publish_basic_authentication_enabled = true" in findings[0].message


def test_tf_quoted_true_fires(tmp_path: Path) -> None:
    body = '  webdeploy_publish_basic_authentication_enabled = "true"'
    assert [f.rule for f in _run(tmp_path, "main.tf", _tf("azurerm_linux_web_app", body))] == [
        _EXPLICIT
    ]


def test_tf_absent_arguments_surface_at_low_with_default_message(tmp_path: Path) -> None:
    findings = _run(tmp_path, "main.tf", _tf("azurerm_linux_web_app", "  site_config {}"))
    assert [f.rule for f in findings] == [_DEFAULT]
    assert findings[0].severity == "low"
    assert "documents a default of `true`" in findings[0].message
    assert _is_review_finding(findings[0])
    assert "CWE-1188" in findings[0].standards


def test_tf_one_attribute_false_other_absent_still_surfaces(tmp_path: Path) -> None:
    body = "  ftp_publish_basic_authentication_enabled = false"
    findings = _run(tmp_path, "main.tf", _tf("azurerm_windows_web_app", body))
    assert [f.rule for f in findings] == [_DEFAULT]
    assert "`webdeploy_publish_basic_authentication_enabled` is not set" in findings[0].message
    assert "`ftp_publish_basic_authentication_enabled`" not in findings[0].message


def test_tf_both_false_silent(tmp_path: Path) -> None:
    body = (
        "  ftp_publish_basic_authentication_enabled = false\n"
        "  webdeploy_publish_basic_authentication_enabled = false"
    )
    assert _run(tmp_path, "main.tf", _tf("azurerm_linux_web_app", body)) == []


def test_tf_explicit_true_wins_over_default_one_finding(tmp_path: Path) -> None:
    body = "  webdeploy_publish_basic_authentication_enabled = true"
    findings = _run(tmp_path, "main.tf", _tf("azurerm_linux_function_app", body))
    assert [f.rule for f in findings] == [_EXPLICIT]


def test_tf_variable_default_true_resolves_to_low(tmp_path: Path) -> None:
    text = 'variable "basic_auth" {\n  type    = bool\n  default = true\n}\n' + _tf(
        "azurerm_linux_web_app",
        "  ftp_publish_basic_authentication_enabled = var.basic_auth\n"
        "  webdeploy_publish_basic_authentication_enabled = false",
    )
    findings = _run(tmp_path, "main.tf", text)
    assert [f.rule for f in findings] == [_DEFAULT]
    assert "same-file variable" in findings[0].message


def test_tf_locals_true_resolves_to_low(tmp_path: Path) -> None:
    text = "locals {\n  basic = true\n}\n" + _tf(
        "azurerm_linux_web_app",
        "  ftp_publish_basic_authentication_enabled = local.basic\n"
        "  webdeploy_publish_basic_authentication_enabled = false",
    )
    assert [f.rule for f in _run(tmp_path, "main.tf", text)] == [_DEFAULT]


def test_tf_variable_default_false_or_unresolved_silent(tmp_path: Path) -> None:
    text = 'variable "b" {\n  default = false\n}\n' + _tf(
        "azurerm_linux_web_app",
        "  ftp_publish_basic_authentication_enabled = var.b\n"
        "  webdeploy_publish_basic_authentication_enabled = var.not_declared_here",
    )
    assert _run(tmp_path, "main.tf", text) == []
    text = 'variable "b" {\n  type = bool\n}\n' + _tf(
        "azurerm_linux_web_app",
        "  ftp_publish_basic_authentication_enabled = var.b\n"
        "  webdeploy_publish_basic_authentication_enabled = !var.b",
    )
    assert _run(tmp_path, "main.tf", text) == []


def test_tf_commented_true_does_not_fire(tmp_path: Path) -> None:
    body = (
        "  # ftp_publish_basic_authentication_enabled = true\n"
        "  ftp_publish_basic_authentication_enabled = false\n"
        "  webdeploy_publish_basic_authentication_enabled = false"
    )
    assert _run(tmp_path, "main.tf", _tf("azurerm_linux_web_app", body)) == []


def test_tf_nested_block_attribute_is_not_the_argument(tmp_path: Path) -> None:
    body = (
        "  ftp_publish_basic_authentication_enabled = false\n"
        "  webdeploy_publish_basic_authentication_enabled = false\n"
        "  site_config {\n    webdeploy_publish_basic_authentication_enabled = true\n  }"
    )
    assert _run(tmp_path, "main.tf", _tf("azurerm_linux_web_app", body)) == []


def test_tf_other_resource_types_silent(tmp_path: Path) -> None:
    for rtype in ("azurerm_app_service", "azurerm_linux_web_app_slot", "azurerm_storage_account"):
        body = "  ftp_publish_basic_authentication_enabled = true"
        assert _run(tmp_path, "main.tf", _tf(rtype, body)) == []


def test_tf_pragma_in_comment_suppresses_but_in_string_does_not(tmp_path: Path) -> None:
    body = (
        "  webdeploy_publish_basic_authentication_enabled = true\n"
        "  # security: allow-azure-basic-publishing-auth"
    )
    assert _run(tmp_path, "main.tf", _tf("azurerm_linux_web_app", body)) == []
    body = (
        "  webdeploy_publish_basic_authentication_enabled = true\n"
        '  notes = "# security: allow-azure-basic-publishing-auth"'
    )
    assert [f.rule for f in _run(tmp_path, "main.tf", _tf("azurerm_linux_web_app", body))] == [
        _EXPLICIT
    ]


def test_tf_nonproduct_path_silent(tmp_path: Path) -> None:
    body = "  webdeploy_publish_basic_authentication_enabled = true"
    assert _run(tmp_path, "examples/main.tf", _tf("azurerm_linux_web_app", body)) == []


# --- azapi -------------------------------------------------------------------------------------
def _azapi(allow: str, rtype: str = "Microsoft.Web/sites/basicPublishingCredentialsPolicies") -> str:
    return (
        'resource "azapi_resource" "scm" {\n'
        f'  type      = "{rtype}@2022-09-01"\n'
        '  name      = "scm"\n'
        "  parent_id = azurerm_linux_web_app.app.id\n"
        f"  body = {{\n    properties = {{\n      allow = {allow}\n    }}\n  }}\n"
        "}\n"
    )


def test_azapi_allow_true_fires_and_false_silent(tmp_path: Path) -> None:
    assert [f.rule for f in _run(tmp_path, "main.tf", _azapi("true"))] == [_EXPLICIT]
    assert _run(tmp_path, "main.tf", _azapi("false")) == []


def test_azapi_other_type_with_allow_true_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "main.tf", _azapi("true", "Microsoft.Web/sites/config")) == []
