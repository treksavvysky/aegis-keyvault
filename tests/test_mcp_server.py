"""Tests for the minimal Aegis MCP tool surface."""

import httpx

from services.aegis import mcp_server


def test_create_charon_ssh_key_is_narrowly_scoped(monkeypatch):
    """Charon key creation only requests ssh.connect for the selected host."""
    calls = []

    def fake_post(url, headers, json, timeout):
        calls.append({"url": url, "headers": headers, "json": json, "timeout": timeout})
        return httpx.Response(
            200,
            json={
                "api_key": "key.secret",
                "key_id": "key",
                "principal_id": "principal",
            },
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(mcp_server.httpx, "post", fake_post)

    result = mcp_server.aegis_create_charon_ssh_key(
        admin_token="admin",
        principal_name="agent",
        server_name="codejourney",
    )

    assert result["success"] is True
    assert result["allowed_scopes"] == ["ssh.connect"]
    assert result["allowed_resources"] == ["host:codejourney"]
    assert calls[0]["url"].endswith("/v1/keys")
    assert calls[0]["headers"]["X-Admin-Token"] == "admin"
    assert calls[0]["json"] == {
        "principal_name": "agent",
        "principal_type": "service",
        "allowed_scopes": ["ssh.connect"],
        "allowed_resources": ["host:codejourney"],
    }


def test_mint_charon_ssh_token_is_narrowly_scoped(monkeypatch):
    """Token minting only requests aud=charon and ssh.connect for one host."""
    calls = []

    def fake_post(url, headers, json, timeout):
        calls.append({"url": url, "headers": headers, "json": json, "timeout": timeout})
        return httpx.Response(
            200,
            json={
                "access_token": "jwt",
                "token_type": "bearer",
                "expires_in": 300,
                "jti": "jti-123",
            },
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(mcp_server.httpx, "post", fake_post)

    result = mcp_server.aegis_mint_charon_ssh_token(
        api_key="key.secret",
        server_name="codejourney",
        ttl_seconds=300,
    )

    assert result["success"] is True
    assert result["aud"] == "charon"
    assert result["scopes"] == ["ssh.connect"]
    assert result["resource"] == "host:codejourney"
    assert calls[0]["url"].endswith("/v1/token")
    assert calls[0]["headers"]["Authorization"] == "Bearer key.secret"
    assert calls[0]["json"] == {
        "aud": "charon",
        "scopes": ["ssh.connect"],
        "ttl_seconds": 300,
        "resource": "host:codejourney",
    }


def test_server_name_validation_rejects_resource_injection():
    """Server names cannot smuggle arbitrary resource strings."""
    result = mcp_server.aegis_mint_charon_ssh_token(
        api_key="key.secret",
        server_name="host:other",
    )

    assert result["success"] is False
    assert "server_name" in result["error"]


def test_mcp_server_exposes_no_secret_retrieval_tool():
    """The MCP module must not expose a tool that returns secret values."""
    exported = {
        name
        for name in dir(mcp_server)
        if name.startswith("aegis_") and callable(getattr(mcp_server, name))
    }

    assert exported == {
        "aegis_create_charon_ssh_key",
        "aegis_mint_charon_ssh_token",
    }
