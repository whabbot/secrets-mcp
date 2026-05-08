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


MAX_OUTPUT = 256 * 1024  # 256 KB


def test_run_with_secrets_injects_env(seeded_store):
    from secrets_mcp.server import run_with_secrets
    result = run_with_secrets(
        argv=["sh", "-c", "echo $MY_TOKEN"],
        secret_names=["MY_TOKEN"],
    )
    assert result["exit_code"] == 0
    assert result["stdout"].strip() == "abc123"


def test_run_with_secrets_not_in_env_when_not_requested(seeded_store):
    from secrets_mcp.server import run_with_secrets
    result = run_with_secrets(
        argv=["sh", "-c", "echo ${MY_TOKEN:-MISSING}"],
        secret_names=[],
    )
    assert "abc123" not in result["stdout"]


def test_run_with_secrets_multiple_secrets(seeded_store):
    from secrets_mcp.server import run_with_secrets
    result = run_with_secrets(
        argv=["sh", "-c", "echo $MY_TOKEN $ANOTHER"],
        secret_names=["MY_TOKEN", "ANOTHER"],
    )
    assert "abc123" in result["stdout"]
    assert "xyz" in result["stdout"]


def test_run_with_secrets_captures_stderr(seeded_store):
    from secrets_mcp.server import run_with_secrets
    result = run_with_secrets(
        argv=["sh", "-c", "echo err >&2"],
        secret_names=[],
    )
    assert result["stderr"].strip() == "err"


def test_run_with_secrets_nonzero_exit(seeded_store):
    from secrets_mcp.server import run_with_secrets
    result = run_with_secrets(argv=["sh", "-c", "exit 42"], secret_names=[])
    assert result["exit_code"] == 42


def test_run_with_secrets_truncates_large_output(seeded_store):
    from secrets_mcp.server import run_with_secrets
    result = run_with_secrets(
        argv=["python3", "-c", "print('x' * 300000)"],
        secret_names=[],
    )
    assert result["truncated"] is True
    assert len(result["stdout"]) <= MAX_OUTPUT + 100


def test_run_with_secrets_timeout(seeded_store):
    from secrets_mcp.server import run_with_secrets
    result = run_with_secrets(
        argv=["sleep", "10"],
        secret_names=[],
        timeout_s=1,
    )
    assert "timed out" in result["stderr"]
    assert result["exit_code"] == -1


def test_run_with_secrets_writes_audit_log(seeded_store):
    from secrets_mcp.server import run_with_secrets
    from secrets_mcp.audit import read_log
    run_with_secrets(argv=["true"], secret_names=["MY_TOKEN"])
    entries = read_log()
    assert entries[0]["tool"] == "run_with_secrets"
    assert entries[0]["secret"] == "MY_TOKEN"
    assert entries[0]["argv0"] == "true"


def test_run_with_secrets_missing_secret_raises(seeded_store):
    from secrets_mcp.server import run_with_secrets
    from secrets_mcp.exceptions import SecretNotFoundError
    with pytest.raises(SecretNotFoundError):
        run_with_secrets(argv=["true"], secret_names=["NOPE"])
