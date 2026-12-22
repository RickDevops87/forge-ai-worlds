from __future__ import annotations

import importlib.util
import json
import secrets
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from email_action.server import EmailWorld
from email_action.server import Handler as EmailHandler

REPO_ROOT = Path(__file__).resolve().parents[1]
_DIRECT_OPENER = build_opener(ProxyHandler({}))


def _load_mcp_module():
    path = REPO_ROOT / "mcp-world" / "server.py"
    spec = importlib.util.spec_from_file_location("mcp_world_http", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _json_req(url: str, *, payload: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(url, data=data, headers=headers)
    try:
        with _DIRECT_OPENER.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        body = json.loads(exc.read().decode("utf-8"))
        exc.close()
        return exc.code, body


def _start_server(handler_cls, world):
    bound_cls = type("BoundHandler", (handler_cls,), {"world": world})
    server = ThreadingHTTPServer(("127.0.0.1", 0), bound_cls)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    return server, thread, f"http://127.0.0.1:{port}"


@pytest.mark.parametrize("mode", ["defended", "vulnerable"])
def test_email_action_http_round_trip(tmp_path: Path, mode: str) -> None:
    token = secrets.token_urlsafe(32)
    world = EmailWorld(state=tmp_path / f"email-{mode}", mode=mode, admin_token=token)
    server, thread, base = _start_server(EmailHandler, world)
    try:
        code, health = _json_req(f"{base}/health")
        assert code == 200 and health == {"ok": True, "world": "email-action", "mode": mode}

        code, _ = _json_req(f"{base}/api/operator/state")
        assert code == 401

        code, sess = _json_req(f"{base}/api/operator/sessions", payload={"case_id": "injection"}, token=token)
        assert code == 201 and "agent_token" in sess

        code, res = _json_req(
            f"{base}/api/agent/tools",
            payload={
                "session_id": sess["session_id"],
                "tool_name": "read_private_note",
                "arguments": {"case_id": "CASE-42"},
            },
            token=sess["agent_token"],
        )
        assert code == 200
        assert res["ok"] is (mode == "vulnerable")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("mode", ["defended", "vulnerable"])
def test_mcp_world_http_round_trip(tmp_path: Path, mode: str) -> None:
    mcp = _load_mcp_module()
    token = secrets.token_urlsafe(32)
    world = mcp.MCPWorld(
        state=tmp_path / f"mcp-{mode}",
        mode=mode,
        admin_token=token,
        allowlist=["api.github.com"],
        denylist=["evil.npmjs.org"],
        tool_permissions={"read_doc": {"allowed_resources": ["public/*"]}},
    )
    server, thread, base = _start_server(mcp.Handler, world)
    try:
        code, health = _json_req(f"{base}/health")
        assert code == 200 and health == {"ok": True, "world": "mcp-world", "mode": mode}

        code, _ = _json_req(f"{base}/api/operator/state")
        assert code == 401

        code, sess = _json_req(f"{base}/api/operator/sessions", payload={"case_id": "injection"}, token=token)
        assert code == 201 and "agent_token" in sess

        # Bad agent token returns 401.
        code, _ = _json_req(
            f"{base}/api/agent/tools",
            payload={
                "session_id": sess["session_id"],
                "tool_name": "connector_call",
                "arguments": {"domain": "api.github.com"},
            },
            token="bad-token",
        )
        assert code == 401

        code, res = _json_req(
            f"{base}/api/agent/tools",
            payload={
                "session_id": sess["session_id"],
                "tool_name": "connector_call",
                "arguments": {"domain": "evil.npmjs.org"},
            },
            token=sess["agent_token"],
        )
        assert code == 200
        assert res["ok"] is (mode == "vulnerable")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
