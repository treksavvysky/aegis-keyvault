"""Optional sops + age encrypted secrets backend for Aegis (Option 3b).

Keeps encrypted secret values in a .sops.yaml-governed directory of YAML files
so static secrets are encrypted at rest to multiple age recipients (e.g. a
host identity key plus an offline recovery key), diffable by key name in Git,
and never written as plaintext to disk during reads or updates.

This module is pure stdlib and calls the `sops` CLI directly with strict path
confinement inside `store_dir`. It does not alter Aegis's existing Fernet
SQLite backend or expose any plaintext values to logs.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

VALID_NAME_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
DEFAULT_SOPS_BIN = "sops"
SOPS_REF_PREFIX = "sops://"


def format_sops_ref(rel_path: str, key: str) -> str:
    """Build a non-plaintext SQLite pointer to a SOPS-encrypted key."""
    return f"{SOPS_REF_PREFIX}{rel_path}#{key}"


def parse_sops_ref(value: str) -> tuple[str, str] | None:
    """Parse a `sops://<rel_path>#<key>` pointer, or return None if not a SOPS ref."""
    if not value.startswith(SOPS_REF_PREFIX):
        return None
    body = value[len(SOPS_REF_PREFIX) :]
    if "#" not in body:
        raise SopsStoreError(f"Invalid SOPS reference: {value!r}")
    rel_path, key = body.split("#", 1)
    if not rel_path or not key:
        raise SopsStoreError(f"Invalid SOPS reference: {value!r}")
    return rel_path, key


class SopsStoreError(RuntimeError):
    """Raised when the sops+age store cannot safely complete an operation."""


class SopsStore:
    def __init__(
        self,
        store_dir: str | Path,
        *,
        age_key_file: str | Path | None = None,
        sops_bin: str | None = None,
    ) -> None:
        self.store_dir = Path(store_dir).resolve()
        self.age_key_file = Path(age_key_file).resolve() if age_key_file else None
        self.sops_bin = sops_bin or os.getenv("AEGIS_SOPS_BIN", DEFAULT_SOPS_BIN)

    def _env(self) -> dict[str, str]:
        env = os.environ.copy()
        if self.age_key_file is not None:
            env["SOPS_AGE_KEY_FILE"] = str(self.age_key_file)
        return env

    def _resolve_file(self, rel_path: str) -> Path:
        if not rel_path or rel_path.startswith("/") or ".." in Path(rel_path).parts:
            raise SopsStoreError(f"Invalid relative store path: {rel_path!r}")
        if not rel_path.endswith((".yaml", ".yml")):
            raise SopsStoreError(f"Store file must end with .yaml or .yml: {rel_path!r}")
        target = (self.store_dir / rel_path).resolve()
        try:
            target.relative_to(self.store_dir)
        except ValueError as exc:
            raise SopsStoreError(f"Path escapes store_dir: {rel_path!r}") from exc
        if target.is_symlink():
            raise SopsStoreError(f"Refusing to operate on symlink: {rel_path!r}")
        return target

    @staticmethod
    def _validate_key(key: str) -> str:
        k = key.strip()
        if not VALID_NAME_RE.fullmatch(k):
            raise SopsStoreError(
                f"Invalid secret key name {key!r}; allowed: letters, digits, '.', '_', ':', '-'."
            )
        return k

    def _run_sops(self, args: list[str], *, cwd: Path | None = None) -> str:
        proc = subprocess.run(
            [self.sops_bin, *args],
            cwd=str(cwd or self.store_dir),
            env=self._env(),
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            # Never echo stdout on failure in case partial plaintext appeared.
            detail = (proc.stderr or "sops command failed").strip()
            raise SopsStoreError(detail)
        return proc.stdout

    def is_available(self) -> bool:
        return (
            shutil.which(self.sops_bin) is not None
            and (self.store_dir / ".sops.yaml").is_file()
        )

    def list_keys(self, rel_path: str) -> list[str]:
        """Return secret key names without decrypting any values."""
        target = self._resolve_file(rel_path)
        if not target.is_file():
            return []
        keys: list[str] = []
        with target.open("r", encoding="utf-8") as f:
            for line in f:
                if line.startswith((" ", "\t", "#", "-", "\n")):
                    continue
                stripped = line.rstrip("\r\n")
                if stripped == "sops:":
                    break
                if ": " in stripped:
                    name = stripped.split(": ", 1)[0].strip()
                elif stripped.endswith(":"):
                    name = stripped[:-1].strip()
                else:
                    continue
                if len(name) >= 2 and name[0] == name[-1] and name[0] in ("'", '"'):
                    name = name[1:-1]
                if name == "sops":
                    break
                if name:
                    keys.append(name)
        return keys

    def get(self, rel_path: str, key: str) -> str:
        """Decrypt and return one secret value without writing plaintext to disk."""
        target = self._resolve_file(rel_path)
        safe_key = self._validate_key(key)
        if not target.is_file():
            raise SopsStoreError(f"Secret file not found: {rel_path}")
        extract_expr = f'["{safe_key}"]'
        raw = self._run_sops(
            ["--decrypt", "--extract", extract_expr, str(target.relative_to(self.store_dir))]
        )
        return raw.rstrip("\n")

    def set(self, rel_path: str, key: str, value: str) -> None:
        """Create or rotate one encrypted secret value inside `rel_path`."""
        target = self._resolve_file(rel_path)
        safe_key = self._validate_key(key)
        if not isinstance(value, str) or value == "":
            raise SopsStoreError("Secret value must be a non-empty string.")
        if not (self.store_dir / ".sops.yaml").is_file():
            raise SopsStoreError(f"Missing .sops.yaml in {self.store_dir}")

        target.parent.mkdir(parents=True, exist_ok=True)
        rel = str(target.relative_to(self.store_dir))

        if not target.exists():
            # Create the initial file with a single key, then encrypt in place.
            # Write with mode 0600 immediately to avoid a world-readable window.
            yaml_key = json.dumps(safe_key) if ":" in safe_key else safe_key
            fd, temp_name = tempfile.mkstemp(dir=target.parent, prefix=".sops-init.")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(f"{yaml_key}: {json.dumps(value)}\n")
                os.chmod(temp_name, 0o600)
                os.replace(temp_name, target)
            except Exception:
                if os.path.exists(temp_name):
                    os.unlink(temp_name)
                raise
            try:
                self._run_sops(["--encrypt", "--in-place", rel])
            except Exception:
                # Never leave plaintext behind if encryption fails.
                if target.exists():
                    target.unlink()
                raise
            os.chmod(target, 0o600)
            return

        self._run_sops(["set", rel, json.dumps([safe_key]), json.dumps(value)])
        os.chmod(target, 0o600)

    def delete(self, rel_path: str, key: str) -> bool:
        """Remove one key from an encrypted file while preserving other keys."""
        target = self._resolve_file(rel_path)
        safe_key = self._validate_key(key)
        if not target.is_file():
            return False
        if safe_key not in self.list_keys(rel_path):
            return False
        rel = str(target.relative_to(self.store_dir))
        self._run_sops(["unset", rel, json.dumps([safe_key])])
        os.chmod(target, 0o600)
        return True
