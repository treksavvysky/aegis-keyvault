import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from services.aegis.models import Secret
from services.aegis.sops_store import (
    SopsStore,
    SopsStoreError,
    format_sops_ref,
    parse_sops_ref,
)


def _find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    env_override = os.getenv(f"TEST_{name.upper().replace('-', '_')}_BIN")
    if env_override and Path(env_override).is_file():
        return env_override
    return None


@pytest.fixture
def sops_env(tmp_path: Path):
    sops_bin = _find_tool("sops")
    keygen_bin = _find_tool("age-keygen")
    if not sops_bin or not keygen_bin:
        pytest.skip("sops and age-keygen binaries are required for sops_store tests")

    keys_dir = tmp_path / "keys"
    keys_dir.mkdir(mode=0o700)
    store_dir = tmp_path / "store"
    store_dir.mkdir(mode=0o700)

    def make_key(name: str) -> tuple[Path, str]:
        priv = keys_dir / f"{name}.key"
        subprocess.run([keygen_bin, "-o", str(priv)], check=True, capture_output=True, text=True)
        os.chmod(priv, 0o600)
        pub = subprocess.run([keygen_bin, "-y", str(priv)], check=True, capture_output=True, text=True).stdout.strip()
        return priv, pub

    recovery_key, recovery_pub = make_key("recovery")
    cj_key, cj_pub = make_key("codejourney")
    atlas_key, atlas_pub = make_key("atlas-xxl")

    (store_dir / ".sops.yaml").write_text(
        "creation_rules:\n"
        f'  - path_regex: ^codejourney/.*\\.yaml$\n    age: "{recovery_pub},{cj_pub}"\n'
        f'  - path_regex: ^atlas-xxl/.*\\.yaml$\n    age: "{recovery_pub},{atlas_pub}"\n',
        encoding="utf-8",
    )

    return {
        "sops_bin": sops_bin,
        "store_dir": store_dir,
        "recovery_key": recovery_key,
        "cj_key": cj_key,
        "atlas_key": atlas_key,
    }


def test_set_get_list_rotate_delete(sops_env):
    store = SopsStore(
        sops_env["store_dir"],
        age_key_file=sops_env["atlas_key"],
        sops_bin=sops_env["sops_bin"],
    )
    assert store.is_available()

    rel = "atlas-xxl/devops-hub.yaml"
    store.set(rel, "CODEJOURNEY_ASSISTANT_TOKEN", "da_secret_v1")
    store.set(rel, "DB_PASSWORD", "db_pass_123")

    encrypted_path = sops_env["store_dir"] / rel
    assert stat.S_IMODE(encrypted_path.stat().st_mode) == 0o600
    raw_disk = encrypted_path.read_text(encoding="utf-8")
    assert "da_secret_v1" not in raw_disk
    assert "db_pass_123" not in raw_disk
    assert "CODEJOURNEY_ASSISTANT_TOKEN:" in raw_disk

    assert store.list_keys(rel) == ["CODEJOURNEY_ASSISTANT_TOKEN", "DB_PASSWORD"]
    assert store.get(rel, "CODEJOURNEY_ASSISTANT_TOKEN") == "da_secret_v1"
    assert store.get(rel, "DB_PASSWORD") == "db_pass_123"

    # Rotate one key and ensure the other is preserved
    store.set(rel, "CODEJOURNEY_ASSISTANT_TOKEN", "da_secret_v2")
    assert store.get(rel, "CODEJOURNEY_ASSISTANT_TOKEN") == "da_secret_v2"
    assert store.get(rel, "DB_PASSWORD") == "db_pass_123"

    # Recovery key can also decrypt
    recovery_store = SopsStore(
        sops_env["store_dir"],
        age_key_file=sops_env["recovery_key"],
        sops_bin=sops_env["sops_bin"],
    )
    assert recovery_store.get(rel, "CODEJOURNEY_ASSISTANT_TOKEN") == "da_secret_v2"

    # Delete one key
    assert store.delete(rel, "DB_PASSWORD") is True
    assert store.delete(rel, "DB_PASSWORD") is False
    assert store.list_keys(rel) == ["CODEJOURNEY_ASSISTANT_TOKEN"]


def test_cross_host_isolation(sops_env):
    cj_store = SopsStore(
        sops_env["store_dir"],
        age_key_file=sops_env["cj_key"],
        sops_bin=sops_env["sops_bin"],
    )
    atlas_store = SopsStore(
        sops_env["store_dir"],
        age_key_file=sops_env["atlas_key"],
        sops_bin=sops_env["sops_bin"],
    )

    cj_store.set("codejourney/fluxion.yaml", "FLUXION_API_KEY", "cj_only_secret")
    assert cj_store.get("codejourney/fluxion.yaml", "FLUXION_API_KEY") == "cj_only_secret"

    with pytest.raises(SopsStoreError):
        atlas_store.get("codejourney/fluxion.yaml", "FLUXION_API_KEY")


def test_path_and_key_guardrails(tmp_path: Path):
    store = SopsStore(tmp_path)
    with pytest.raises(SopsStoreError):
        store.get("../escape.yaml", "KEY")
    with pytest.raises(SopsStoreError):
        store.get("/etc/passwd", "KEY")
    with pytest.raises(SopsStoreError):
        store.get("host/file.txt", "KEY")
    with pytest.raises(SopsStoreError):
        store.set("host/file.yaml", "bad key!", "val")


def test_colon_key_names_supported(sops_env):
    store = SopsStore(
        sops_env["store_dir"],
        age_key_file=sops_env["atlas_key"],
        sops_bin=sops_env["sops_bin"],
    )
    rel = "atlas-xxl/ssh.yaml"
    store.set(rel, "ssh-pass:server1", "s3cr3t")
    assert store.list_keys(rel) == ["ssh-pass:server1"]
    assert store.get(rel, "ssh-pass:server1") == "s3cr3t"
    assert store.delete(rel, "ssh-pass:server1") is True
    assert store.list_keys(rel) == []


def test_sops_ref_helpers():
    ref = format_sops_ref("codejourney/fluxion.yaml", "ssh-pass:server1")
    assert ref == "sops://codejourney/fluxion.yaml#ssh-pass:server1"
    assert parse_sops_ref(ref) == ("codejourney/fluxion.yaml", "ssh-pass:server1")
    assert parse_sops_ref("gAAAAA_fernet_ciphertext") is None
    with pytest.raises(SopsStoreError):
        parse_sops_ref("sops://missing-hash")
    with pytest.raises(SopsStoreError):
        parse_sops_ref("sops://file.yaml#")


class _MemorySopsStore:
    """In-memory stub to test HTTP API wiring even without host sops binaries."""

    def __init__(self, tmp_path: Path) -> None:
        self._delegate = SopsStore(tmp_path)
        self.age_key_file = None
        self.data: dict[tuple[str, str], str] = {}

    def is_available(self) -> bool:
        return True

    def set(self, rel_path: str, key: str, value: str) -> None:
        self._delegate._resolve_file(rel_path)
        safe_key = self._delegate._validate_key(key)
        if not isinstance(value, str) or value == "":
            raise SopsStoreError("Secret value must be a non-empty string.")
        self.data[(rel_path, safe_key)] = value

    def get(self, rel_path: str, key: str) -> str:
        self._delegate._resolve_file(rel_path)
        safe_key = self._delegate._validate_key(key)
        if (rel_path, safe_key) not in self.data:
            raise SopsStoreError(f"Secret key not found: {key}")
        return self.data[(rel_path, safe_key)]

    def delete(self, rel_path: str, key: str) -> bool:
        self._delegate._resolve_file(rel_path)
        safe_key = self._delegate._validate_key(key)
        return self.data.pop((rel_path, safe_key), None) is not None


def test_secrets_api_wired_to_sops_with_fernet_fallback(client, db_session, monkeypatch, tmp_path):
    # Create a legacy Fernet secret before enabling SOPS backend
    res = client.post(
        "/v1/secrets",
        headers={"X-Admin-Token": "test-admin-token"},
        json={"name": "legacy-secret", "value": "fernet-val", "resource": "host:legacy"},
    )
    assert res.status_code == 200

    # Switch to opt-in SOPS backend
    stub = _MemorySopsStore(tmp_path)
    monkeypatch.setenv("AEGIS_SECRETS_BACKEND", "sops")
    monkeypatch.setenv("AEGIS_SOPS_DEFAULT_FILE", "codejourney/aegis.yaml")
    monkeypatch.setattr("services.aegis.main.get_sops_store", lambda: stub)

    # Create a SOPS-backed secret with explicit sops_file and colon name
    res = client.post(
        "/v1/secrets",
        headers={"X-Admin-Token": "test-admin-token"},
        json={
            "name": "ssh-pass:srv1",
            "value": "sops-secret-v1",
            "resource": "host:srv1",
            "sops_file": "codejourney/ssh.yaml",
        },
    )
    assert res.status_code == 200

    # SQLite stores only a pointer, never plaintext
    row = db_session.query(Secret).filter_by(name="ssh-pass:srv1").one()
    assert row.value_encrypted == "sops://codejourney/ssh.yaml#ssh-pass:srv1"
    assert "sops-secret-v1" not in row.value_encrypted

    # Reject path traversal in sops_file
    bad = client.post(
        "/v1/secrets",
        headers={"X-Admin-Token": "test-admin-token"},
        json={
            "name": "bad-path",
            "value": "val",
            "sops_file": "../escape.yaml",
        },
    )
    assert bad.status_code == 400

    # Mint resource-bound token and retrieve SOPS secret
    key_res = client.post(
        "/v1/keys",
        headers={"X-Admin-Token": "test-admin-token"},
        json={
            "principal_name": "svc",
            "principal_type": "service",
            "allowed_scopes": ["secrets.read"],
        },
    )
    api_key = key_res.json()["api_key"]

    tok_srv1 = client.post(
        "/v1/token",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"aud": "aegis", "scopes": ["secrets.read"], "ttl_seconds": 300, "resource": "host:srv1"},
    ).json()["access_token"]

    got = client.get("/v1/secrets/ssh-pass:srv1", headers={"Authorization": f"Bearer {tok_srv1}"})
    assert got.status_code == 200
    assert got.json()["value"] == "sops-secret-v1"

    # Legacy Fernet secret remains readable as fallback
    tok_legacy = client.post(
        "/v1/token",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"aud": "aegis", "scopes": ["secrets.read"], "ttl_seconds": 300, "resource": "host:legacy"},
    ).json()["access_token"]
    got_legacy = client.get("/v1/secrets/legacy-secret", headers={"Authorization": f"Bearer {tok_legacy}"})
    assert got_legacy.status_code == 200
    assert got_legacy.json()["value"] == "fernet-val"

    # Rotate SOPS secret in place
    rot = client.put(
        "/v1/secrets/ssh-pass:srv1",
        headers={"X-Admin-Token": "test-admin-token"},
        json={"value": "sops-secret-v2"},
    )
    assert rot.status_code == 200
    got_v2 = client.get("/v1/secrets/ssh-pass:srv1", headers={"Authorization": f"Bearer {tok_srv1}"})
    assert got_v2.status_code == 200
    assert got_v2.json()["value"] == "sops-secret-v2"

    # Delete removes key from SOPS store and soft-deletes in SQLite
    deleted = client.delete(
        "/v1/secrets/ssh-pass:srv1",
        headers={"X-Admin-Token": "test-admin-token"},
    )
    assert deleted.status_code == 200
    assert ("codejourney/ssh.yaml", "ssh-pass:srv1") not in stub.data
    got_after = client.get("/v1/secrets/ssh-pass:srv1", headers={"Authorization": f"Bearer {tok_srv1}"})
    assert got_after.status_code == 404
