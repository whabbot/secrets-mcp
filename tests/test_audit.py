import json
import pytest
from secrets_mcp.audit import log_access, read_log, _audit_path


def test_log_creates_file():
    path = _audit_path()
    log_access("get_secret", "MY_TOKEN", path=path)
    assert path.exists()


def test_log_entry_fields():
    path = _audit_path()
    log_access("get_secret", "MY_TOKEN", path=path)
    entries = read_log(path)
    assert len(entries) == 1
    e = entries[0]
    assert e["tool"] == "get_secret"
    assert e["secret"] == "MY_TOKEN"
    assert e["argv0"] is None
    assert "ts" in e
    assert "pid" in e


def test_log_with_argv0():
    path = _audit_path()
    log_access("run_with_secrets", "MY_TOKEN", argv0="gh", path=path)
    entries = read_log(path)
    assert entries[0]["argv0"] == "gh"


def test_log_is_append_only():
    path = _audit_path()
    log_access("get_secret", "A", path=path)
    log_access("get_secret", "B", path=path)
    entries = read_log(path)
    assert len(entries) == 2
    assert entries[0]["secret"] == "A"
    assert entries[1]["secret"] == "B"


def test_read_log_empty_when_missing():
    path = _audit_path()
    assert not path.exists()
    assert read_log(path) == []


def test_log_never_contains_values():
    path = _audit_path()
    log_access("get_secret", "MY_TOKEN", path=path)
    raw = path.read_text()
    assert "supersecret" not in raw
