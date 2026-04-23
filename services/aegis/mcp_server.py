"""Minimal MCP server for Aegis token issuance workflows."""

import os
import re
from typing import Any

import httpx
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

load_dotenv()

mcp = FastMCP("Aegis KeyVault")

DEFAULT_AEGIS_URL = "http://localhost:8001"
CHARON_AUDIENCE = "charon"
SSH_CONNECT_SCOPE = "ssh.connect"
SERVER_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class AegisMCPError(ValueError):
    """Raised when an MCP tool request violates Aegis policy."""


def get_aegis_url() -> str:
    """Return the configured Aegis HTTP API base URL."""
    return os.getenv("AEGIS_URL", DEFAULT_AEGIS_URL).rstrip("/")


def charon_host_resource(server_name: str) -> str:
    """Build the Charon host resource identifier for a server name."""
    normalized = server_name.strip()
    if not SERVER_NAME_PATTERN.fullmatch(normalized):
        raise AegisMCPError(
            "server_name must be 1-128 characters and contain only letters, "
            "numbers, dots, underscores, and hyphens"
        )
    return f"host:{normalized}"


def post_aegis(path: str, headers: dict[str, str], payload: dict[str, Any]) -> dict[str, Any]:
    """POST JSON to the Aegis API and return the decoded response."""
    try:
        response = httpx.post(
            f"{get_aegis_url()}{path}",
            headers=headers,
            json=payload,
            timeout=10.0,
        )
    except httpx.HTTPError as exc:
        raise AegisMCPError(f"Failed to connect to Aegis: {exc}") from exc

    if response.status_code >= 400:
        detail: Any
        try:
            detail = response.json().get("detail", response.text)
        except ValueError:
            detail = response.text
        raise AegisMCPError(f"Aegis API error (HTTP {response.status_code}): {detail}")

    try:
        return response.json()
    except ValueError as exc:
        raise AegisMCPError("Aegis returned an invalid JSON response") from exc


@mcp.tool()
def aegis_create_charon_ssh_key(
    admin_token: str,
    principal_name: str,
    server_name: str,
) -> dict[str, Any]:
    """Create an Aegis API key scoped only to Charon SSH connect for one server."""
    if not admin_token:
        return {"success": False, "error": "admin_token is required"}
    if not principal_name.strip():
        return {"success": False, "error": "principal_name is required"}

    try:
        resource = charon_host_resource(server_name)
        data = post_aegis(
            "/v1/keys",
            headers={
                "Content-Type": "application/json",
                "X-Admin-Token": admin_token,
            },
            payload={
                "principal_name": principal_name.strip(),
                "principal_type": "service",
                "allowed_scopes": [SSH_CONNECT_SCOPE],
                "allowed_resources": [resource],
            },
        )
    except AegisMCPError as exc:
        return {"success": False, "error": str(exc)}

    return {
        "success": True,
        "api_key": data["api_key"],
        "key_id": data["key_id"],
        "principal_id": data["principal_id"],
        "allowed_scopes": [SSH_CONNECT_SCOPE],
        "allowed_resources": [resource],
        "warning": "Store this API key securely. It is returned once and is not retained by MCP.",
    }


@mcp.tool()
def aegis_mint_charon_ssh_token(
    api_key: str,
    server_name: str,
    ttl_seconds: int = 300,
) -> dict[str, Any]:
    """Mint a short-lived Charon SSH token for one server using an Aegis API key."""
    if not api_key:
        return {"success": False, "error": "api_key is required"}
    if ttl_seconds <= 0:
        return {"success": False, "error": "ttl_seconds must be positive"}

    try:
        resource = charon_host_resource(server_name)
        data = post_aegis(
            "/v1/token",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
            },
            payload={
                "aud": CHARON_AUDIENCE,
                "scopes": [SSH_CONNECT_SCOPE],
                "ttl_seconds": ttl_seconds,
                "resource": resource,
            },
        )
    except AegisMCPError as exc:
        return {"success": False, "error": str(exc)}

    return {
        "success": True,
        "access_token": data["access_token"],
        "token_type": data["token_type"],
        "expires_in": data["expires_in"],
        "jti": data["jti"],
        "aud": CHARON_AUDIENCE,
        "scopes": [SSH_CONNECT_SCOPE],
        "resource": resource,
    }


def main() -> None:
    """Run the Aegis MCP server over stdio."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
