import os

import keyring
from keyring.errors import PasswordDeleteError

from secrets_mcp.exceptions import KeychainError, KeyMissingError

_SERVICE = "secrets-mcp"
_ACCOUNT = "key"


def get_key() -> bytes:
    try:
        val = keyring.get_password(_SERVICE, _ACCOUNT)
    except Exception as e:
        raise KeychainError(f"Keychain access denied: {e}") from e
    if val is None:
        raise KeyMissingError(
            "key missing in Keychain — store is unreadable; run 'secrets-mcp init --force-reset'"
        )
    return bytes.fromhex(val)


def set_key(key: bytes) -> None:
    try:
        keyring.set_password(_SERVICE, _ACCOUNT, key.hex())
    except Exception as e:
        raise KeychainError(f"Keychain access denied: {e}") from e


def delete_key() -> None:
    try:
        keyring.delete_password(_SERVICE, _ACCOUNT)
    except PasswordDeleteError:
        pass  # already absent is fine
    except Exception as e:
        raise KeychainError(f"Keychain access denied: {e}") from e


def generate_key() -> bytes:
    return os.urandom(32)
