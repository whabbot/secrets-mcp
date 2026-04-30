class SecretsError(Exception):
    """Base for all secrets-mcp errors."""


class StoreError(SecretsError):
    """Store-level errors (missing, corrupt, version mismatch)."""


class StoreMissingError(StoreError):
    """Encrypted store file not found or unreadable."""


class StoreVersionError(StoreError):
    """Store format version not supported by this binary."""


class SecretNotFoundError(StoreError):
    """Named secret does not exist in the store."""


class KeyMissingError(StoreError):
    """Encryption key not found in Keychain."""


class KeychainError(SecretsError):
    """Keychain access failed (e.g. user clicked Deny)."""
