"""Regression tests for 2026-11-24 assessment fixes (/v1/audit, /ready, principal check)."""

from services.aegis.security import mint_token


def test_audit_endpoint_returns_events(client):
    # Unauthorized without admin token
    res = client.get("/v1/audit")
    assert res.status_code == 401

    # Create a key so at least one audit event exists
    key_res = client.post(
        "/v1/keys",
        headers={"X-Admin-Token": "test-admin-token"},
        json={"principal_name": "audit-svc", "principal_type": "service", "allowed_scopes": ["repo.read"]},
    )
    assert key_res.status_code == 200

    res = client.get("/v1/audit", headers={"X-Admin-Token": "test-admin-token"})
    assert res.status_code == 200
    logs = res.json()["logs"]
    assert any(item["event_type"] == "key.created" for item in logs)


def test_ready_endpoint_fernet_ok_and_missing_key(client, monkeypatch):
    res = client.get("/ready")
    assert res.status_code == 200
    assert res.json() == {"status": "ready", "backend": "fernet"}

    monkeypatch.delenv("AEGIS_ENCRYPTION_KEY", raising=False)
    res_bad = client.get("/ready")
    assert res_bad.status_code == 503
    assert res_bad.json()["reason"] == "encryption_key_unavailable"


def test_ready_endpoint_sops_unconfigured(client, monkeypatch):
    monkeypatch.setenv("AEGIS_SECRETS_BACKEND", "sops")
    monkeypatch.delenv("AEGIS_SOPS_STORE_DIR", raising=False)
    res = client.get("/ready")
    assert res.status_code == 503
    assert res.json()["reason"] == "sops_store_unconfigured"


def test_introspect_rejects_nonexistent_principal(client):
    # Mint a validly signed JWT for a principal ID that does not exist in the DB
    token, _, _ = mint_token(
        sub="nonexistent-principal-id",
        scopes=["secrets.read"],
        aud="aegis",
        ttl_seconds=60,
        resource="host:srv1",
    )
    res = client.post(
        "/v1/introspect",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Admin-Token": "test-admin-token",
        },
        json={"expected_aud": "aegis"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["active"] is False
    assert data["reason"] == "disabled_principal"
