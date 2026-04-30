import pytest
from unittest.mock import patch
from secrets_mcp.keychain import get_key, set_key, delete_key, generate_key
from secrets_mcp.exceptions import KeyMissingError, KeychainError


def test_set_and_get_key(test_key, mock_keyring):
    # mock_keyring pre-seeds ("secrets-mcp", "key") with test_key.hex()
    result = get_key()
    assert result == test_key


def test_get_key_missing():
    with patch("keyring.get_password", return_value=None):
        with pytest.raises(KeyMissingError, match="key missing"):
            get_key()


def test_set_key_stores_hex(test_key):
    captured = {}
    def fake_set(service, account, value):
        captured["value"] = value
    with patch("keyring.set_password", side_effect=fake_set):
        set_key(test_key)
    assert captured["value"] == test_key.hex()


def test_delete_key_removes_entry(mock_keyring):
    delete_key()
    # After delete, get_key should raise KeyMissingError
    with pytest.raises(KeyMissingError):
        get_key()


def test_get_key_propagates_keychain_error():
    with patch("keyring.get_password", side_effect=RuntimeError("denied")):
        with pytest.raises(KeychainError, match="Keychain access denied"):
            get_key()


def test_generate_key_returns_32_bytes():
    key = generate_key()
    assert isinstance(key, bytes)
    assert len(key) == 32


def test_generate_key_is_random():
    k1 = generate_key()
    k2 = generate_key()
    assert k1 != k2
