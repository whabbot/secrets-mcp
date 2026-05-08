import pytest
from secrets_mcp.store import init_store, set_secret
from secrets_mcp.exceptions import SecretNotFoundError, StoreMissingError


@pytest.fixture
def seeded_store(test_key, mock_keyring):
    """Init store and seed two secrets for server tests."""
    init_store(test_key, force=True)
    set_secret(test_key, "MY_TOKEN", "abc123")
    set_secret(test_key, "ANOTHER", "xyz")
    return test_key


def test_list_secret_names(seeded_store):
    from secrets_mcp.server import list_secret_names
    result = list_secret_names()
    assert result == ["ANOTHER", "MY_TOKEN"]


def test_list_secret_names_missing_store(mock_keyring):
    from secrets_mcp.server import list_secret_names
    # No init — store is missing
    with pytest.raises(StoreMissingError):
        list_secret_names()


def test_get_secret_returns_value(seeded_store):
    from secrets_mcp.server import get_secret
    assert get_secret("MY_TOKEN") == "abc123"


def test_get_secret_not_found(seeded_store):
    from secrets_mcp.server import get_secret
    with pytest.raises(SecretNotFoundError):
        get_secret("NOPE")


def test_get_secret_writes_audit_log(seeded_store):
    from secrets_mcp.server import get_secret
    from secrets_mcp.audit import read_log
    get_secret("MY_TOKEN")
    entries = read_log()
    assert len(entries) == 1
    assert entries[0]["tool"] == "get_secret"
    assert entries[0]["secret"] == "MY_TOKEN"
