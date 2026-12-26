import os

from .sops_store import DEFAULT_SOPS_BIN, SopsStore

DEFAULT_DB_URL = "sqlite:///./aegis.db"
DEFAULT_SECRETS_BACKEND = "fernet"
VALID_SECRETS_BACKENDS = {"fernet", "sops"}
DEFAULT_SOPS_FILE = "default/secrets.yaml"


def get_database_url() -> str:
    return os.getenv("AEGIS_DATABASE_URL", DEFAULT_DB_URL)


def get_signing_key() -> str:
    key = os.getenv("AEGIS_SIGNING_KEY")
    if not key:
        raise RuntimeError("AEGIS_SIGNING_KEY is required")
    return key


def get_admin_token() -> str:
    token = os.getenv("AEGIS_ADMIN_TOKEN")
    if not token:
        raise RuntimeError("AEGIS_ADMIN_TOKEN is required")
    return token


def get_encryption_key() -> bytes:
    """Get Fernet encryption key for secrets storage."""
    key = os.getenv("AEGIS_ENCRYPTION_KEY")
    if not key:
        raise RuntimeError("AEGIS_ENCRYPTION_KEY is required for secrets vault")
    return key.encode()


def get_secrets_backend() -> str:
    """Return the configured secrets storage backend ('fernet' or 'sops')."""
    backend = os.getenv("AEGIS_SECRETS_BACKEND", DEFAULT_SECRETS_BACKEND).strip().lower()
    if backend not in VALID_SECRETS_BACKENDS:
        raise RuntimeError(
            f"Invalid AEGIS_SECRETS_BACKEND={backend!r}; expected one of: "
            f"{', '.join(sorted(VALID_SECRETS_BACKENDS))}"
        )
    return backend


def get_sops_store_dir() -> str | None:
    value = os.getenv("AEGIS_SOPS_STORE_DIR", "").strip()
    return value or None


def get_sops_age_key_file() -> str | None:
    value = os.getenv("AEGIS_SOPS_AGE_KEY_FILE", "").strip()
    return value or None


def get_sops_bin() -> str:
    value = os.getenv("AEGIS_SOPS_BIN", DEFAULT_SOPS_BIN).strip()
    return value or DEFAULT_SOPS_BIN


def get_sops_default_file() -> str:
    value = os.getenv("AEGIS_SOPS_DEFAULT_FILE", DEFAULT_SOPS_FILE).strip()
    return value or DEFAULT_SOPS_FILE


def get_sops_store() -> SopsStore:
    """Build a configured SopsStore instance."""
    store_dir = get_sops_store_dir()
    if not store_dir:
        raise RuntimeError("AEGIS_SOPS_STORE_DIR is required when using the sops secrets backend")
    return SopsStore(
        store_dir=store_dir,
        age_key_file=get_sops_age_key_file(),
        sops_bin=get_sops_bin(),
    )


DEFAULT_TTL_SECONDS = 900
MAX_TTL_SECONDS = 1800
