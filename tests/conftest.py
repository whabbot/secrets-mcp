import pytest
from unittest.mock import patch


@pytest.fixture
def test_key() -> bytes:
    """Deterministic 32-byte AES key for tests."""
    return bytes(range(32))


@pytest.fixture(autouse=True)
def isolated_store(tmp_path, monkeypatch):
    """Redirect all data files to tmp_path via XDG_DATA_HOME."""
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    return tmp_path


@pytest.fixture
def mock_keyring(test_key):
    """In-memory keyring backend. Pre-seeds the encryption key."""
    _store: dict[tuple, str] = {}

    def get_password(service, account):
        return _store.get((service, account))

    def set_password(service, account, value):
        _store[(service, account)] = value

    def delete_password(service, account):
        _store.pop((service, account), None)

    # Patch at the keyring module level. This works because keychain.py uses
    # `import keyring; keyring.get_password(...)` — attribute lookup on the
    # module object — so replacing the attribute intercepts all calls.
    with (
        patch("keyring.get_password", side_effect=get_password),
        patch("keyring.set_password", side_effect=set_password),
        patch("keyring.delete_password", side_effect=delete_password),
    ):
        # Pre-seed the key so tests don't need to call init
        set_password("secrets-mcp", "key", test_key.hex())
        yield _store
