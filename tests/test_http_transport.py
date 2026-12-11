import pytest
from mcp.server import Server
from starlette.testclient import TestClient

from mssql_mcp_server.transport import create_http_app, http_settings


@pytest.mark.parametrize("authorization", [None, "Bearer wrong", "Bearer prefix-secret", "Bearer secret-suffix"])
def test_http_rejects_invalid_token(authorization):
    app = create_http_app(Server("test"), "secret", 9002)
    headers = {"Authorization": authorization} if authorization else {}
    with TestClient(app, base_url="http://127.0.0.1:9002") as client:
        assert client.post("/mcp", headers=headers, json={}).status_code == 401


def test_http_initialization():
    app = create_http_app(Server("test"), "secret", 9002)
    with TestClient(app, base_url="http://127.0.0.1:9002") as client:
        response = client.post("/mcp", headers={
            "Authorization": "Bearer secret",
            "Accept": "application/json, text/event-stream",
        }, json={
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "1"}},
        })
        assert response.status_code == 200
        assert response.json()["result"]["serverInfo"]["name"] == "test"


def test_http_rejects_non_loopback(monkeypatch):
    monkeypatch.setenv("MCP_HOST", "0.0.0.0")
    with pytest.raises(ValueError, match="127.0.0.1"):
        http_settings()


def test_http_requires_token(monkeypatch):
    monkeypatch.setenv("MCP_HOST", "127.0.0.1")
    monkeypatch.setenv("MCP_PORT", "9002")
    monkeypatch.delenv("MCP_AUTH_TOKEN", raising=False)
    with pytest.raises(ValueError, match="MCP_AUTH_TOKEN"):
        http_settings()
