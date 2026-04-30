import fcntl
import json
import os
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from secrets_mcp.exceptions import (
    SecretNotFoundError,
    StoreMissingError,
    StoreVersionError,
)

CURRENT_VERSION = 1


def _store_dir() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "secrets-mcp"


def _store_path() -> Path:
    return _store_dir() / "store.json.enc"


def _lock_path() -> Path:
    return _store_dir() / "store.lock"


def _encrypt(key: bytes, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def _decrypt(key: bytes, data: bytes) -> bytes:
    nonce, ct = data[:12], data[12:]
    return AESGCM(key).decrypt(nonce, ct, None)


@contextmanager
def _lock(path: Path | None = None):
    p = path or _lock_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _load_raw(key: bytes, path: Path | None = None) -> dict:
    p = path or _store_path()
    if not p.exists():
        raise StoreMissingError("store missing — run 'secrets-mcp init'")
    try:
        plaintext = _decrypt(key, p.read_bytes())
    except InvalidTag:
        raise StoreMissingError("store is corrupted or key is wrong")
    store = json.loads(plaintext)
    if store.get("version") != CURRENT_VERSION:
        raise StoreVersionError(
            f"unsupported store version {store.get('version')} — upgrade secrets-mcp"
        )
    return store


def _save_raw(key: bytes, store: dict, path: Path | None = None) -> None:
    p = path or _store_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    encrypted = _encrypt(key, json.dumps(store).encode())
    tmp = p.parent / (p.name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(encrypted)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(p)


def init_store(key: bytes, path: Path | None = None, force: bool = False) -> None:
    p = path or _store_path()
    if p.exists() and not force:
        raise FileExistsError(
            f"store already exists at {p} — use --force to overwrite"
        )
    _save_raw(key, {"version": CURRENT_VERSION, "secrets": {}}, p)
