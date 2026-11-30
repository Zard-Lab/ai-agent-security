"""Tests for ClientSuppliedApproverIdentityGuard: planted violations, FP-bait and bypass variants."""
from __future__ import annotations

import pytest

from agentsec.guards.client_supplied_approver_identity import ClientSuppliedApproverIdentityGuard
from tests.guards._common import *  # noqa: F401,F403

_RULE = "client-supplied-approver-identity/approver-from-request-body"


def _prof(root: Path) -> StackProfile:
    return mkprofile(root, features={"python", "fastapi"}, languages={"python"}, python_dirs=["."])


def _run(tmp_path: Path, body: str, name: str = "routes.py") -> list[Finding]:
    (tmp_path / name).write_text(body, encoding="utf-8")
    return ClientSuppliedApproverIdentityGuard().run(tmp_path, _prof(tmp_path))


_MODEL = (
    "from fastapi import APIRouter, Depends\n"
    "from pydantic import BaseModel\n"
    "router = APIRouter()\n"
    "class Decision(BaseModel):\n"
    "    decided_by_user_id: str\n"
    "    note: str = ''\n"
)


def test_fastapi_body_model_identity_used_fires(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        _MODEL
        + '@router.post("/agent-actions/{action_id}/approve")\n'
        "async def approve(action_id: str, body: Decision):\n"
        "    db.write(action_id, body.decided_by_user_id)\n",
    )
    assert [f.rule for f in findings] == [_RULE]
    assert findings[0].severity == "medium"
    assert findings[0].location.endswith("routes.py:9")


@pytest.mark.parametrize("suffix", ["approve", "reject", "request-revision", "request_revision", "approve/"])
def test_route_suffix_variants_fire(tmp_path: Path, suffix: str) -> None:
    findings = _run(
        tmp_path,
        _MODEL + f'@router.post("/a/{{i}}/{suffix}")\n'
        "def h(i: str, body: Decision):\n    return body.decided_by_user_id\n",
    )
    assert any(f.rule == _RULE for f in findings)


def test_model_defined_in_another_file_and_inherited_fires(tmp_path: Path) -> None:
    (tmp_path / "schemas.py").write_text(
        "from pydantic import BaseModel\n"
        "class Base(BaseModel):\n    approved_by: str\n"
        "class Decision(Base):\n    note: str = ''\n",
        encoding="utf-8",
    )
    findings = _run(
        tmp_path,
        "from schemas import Decision\n"
        "from typing import Annotated\n"
        '@router.post("/x/approve")\n'
        "def h(body: Annotated[Decision, Body()]):\n    return body.approved_by\n",
    )
    assert any(f.rule == _RULE for f in findings)


def test_flask_request_json_forms_fire(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        "from flask import request\n"
        '@bp.route("/jobs/<id>/approve", methods=["POST"])\n'
        "def approve(id):\n"
        "    data = request.get_json()\n"
        "    record(id, data['approved_by'])\n"
        '@bp.route("/jobs/<id>/reject", methods=["POST"])\n'
        "def reject(id):\n"
        "    record(id, request.json.get('approver_id'))\n",
    )
    assert len([f for f in findings if f.rule == _RULE]) == 2


def test_dict_typed_body_parameter_fires(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        '@router.post("/t/{i}/approve")\n'
        "async def h(i: str, payload: dict):\n    return payload.get('human_approver')\n",
    )
    assert any(f.rule == _RULE for f in findings)


def test_authenticated_user_is_used_is_silent(tmp_path: Path) -> None:
    """FP-bait: the handler records current_user and the model has no approver field."""
    findings = _run(
        tmp_path,
        "from pydantic import BaseModel\n"
        "class Decision(BaseModel):\n    note: str = ''\n"
        '@router.post("/a/{i}/approve")\n'
        "def h(i: str, body: Decision, current_user=Depends(get_user)):\n"
        "    db.write(i, current_user.id, body.note)\n",
    )
    assert findings == []


def test_identity_field_validated_against_auth_user_is_silent(tmp_path: Path) -> None:
    """FP-bait: reading the claimed identity only to COMPARE it with the authenticated one."""
    findings = _run(
        tmp_path,
        _MODEL
        + '@router.post("/a/{i}/approve")\n'
        "def h(i: str, body: Decision, current_user=Depends(get_user)):\n"
        "    if body.decided_by_user_id != current_user.id:\n"
        "        raise HTTPException(403)\n"
        "    db.write(i, current_user.id)\n",
    )
    assert findings == []


def test_identity_field_present_but_never_read_is_silent(tmp_path: Path) -> None:
    """FP-bait: an audit model that carries the field but the handler ignores it."""
    findings = _run(
        tmp_path,
        _MODEL + '@router.post("/a/{i}/approve")\n'
        "def h(i: str, body: Decision, current_user=Depends(get_user)):\n"
        "    db.write(i, current_user.id)\n",
    )
    assert findings == []


def test_non_approval_route_with_identity_field_is_silent(tmp_path: Path) -> None:
    """FP-bait: the same model on a route that is not an approve/reject/revision action."""
    findings = _run(
        tmp_path,
        _MODEL + '@router.post("/a/{i}/comment")\n'
        "def h(i: str, body: Decision):\n    return body.decided_by_user_id\n"
        '@router.get("/a/{i}/approve")\n'
        "def g(i: str, body: Decision):\n    return body.decided_by_user_id\n",
    )
    assert findings == []


def test_unresolvable_model_class_is_silent(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        "from elsewhere import Decision\n"
        '@router.post("/a/{i}/approve")\n'
        "def h(i: str, body: Decision):\n    return body.decided_by_user_id\n",
    )
    assert findings == []


def test_tests_directory_and_pragma_are_silent(tmp_path: Path) -> None:
    code = (
        _MODEL + '@router.post("/a/{i}/approve")\n'
        "def h(i: str, body: Decision):\n    return body.decided_by_user_id\n"
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_routes.py").write_text(code, encoding="utf-8")
    assert ClientSuppliedApproverIdentityGuard().run(tmp_path, _prof(tmp_path)) == []
    assert _run(tmp_path, "# security: allow-client-supplied-approver-identity\n" + code) == []


def test_syntax_error_file_does_not_crash(tmp_path: Path) -> None:
    assert _run(tmp_path, "def h(:\n") == []


def test_applies_requires_python(tmp_path: Path) -> None:
    g = ClientSuppliedApproverIdentityGuard()
    assert g.applies(_prof(tmp_path)) is True
    assert g.applies(mkprofile(tmp_path, features={"node"})) is False
