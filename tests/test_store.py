import os
import pytest
from cryptography.exceptions import InvalidTag
from secrets_mcp.store import _encrypt, _decrypt, init_store, _load_raw
from secrets_mcp.exceptions import StoreMissingError, StoreVersionError


def test_encrypt_decrypt_roundtrip(test_key, tmp_path):
    plaintext = b"hello secrets"
    ciphertext = _encrypt(test_key, plaintext)
    assert _decrypt(test_key, ciphertext) == plaintext


def test_encrypt_nonce_is_random(test_key):
    ct1 = _encrypt(test_key, b"data")
    ct2 = _encrypt(test_key, b"data")
    assert ct1 != ct2  # different nonces


def test_decrypt_tamper_raises(test_key):
    ct = _encrypt(test_key, b"data")
    tampered = ct[:-1] + bytes([ct[-1] ^ 0xFF])
    with pytest.raises(InvalidTag):
        _decrypt(test_key, tampered)


def test_load_missing_store_raises(test_key, tmp_path):
    path = tmp_path / "nonexistent.enc"
    with pytest.raises(StoreMissingError, match="store missing"):
        _load_raw(test_key, path)


def test_init_and_load_store(test_key, tmp_path):
    path = tmp_path / "store.json.enc"
    init_store(test_key, path)
    assert path.exists()
    store = _load_raw(test_key, path)
    assert store == {"version": 1, "secrets": {}}


def test_load_tampered_store_raises(test_key, tmp_path):
    path = tmp_path / "store.json.enc"
    init_store(test_key, path)
    data = path.read_bytes()
    path.write_bytes(data[:-1] + bytes([data[-1] ^ 0xFF]))
    with pytest.raises(StoreMissingError, match="corrupted"):
        _load_raw(test_key, path)


def test_init_twice_refuses_without_force(test_key, tmp_path):
    path = tmp_path / "store.json.enc"
    init_store(test_key, path)
    with pytest.raises(FileExistsError):
        init_store(test_key, path)


def test_init_force_overwrites(test_key, tmp_path):
    path = tmp_path / "store.json.enc"
    init_store(test_key, path)
    init_store(test_key, path, force=True)  # should not raise
    store = _load_raw(test_key, path)
    assert store["secrets"] == {}
