import pytest
from click.testing import CliRunner
from unittest.mock import patch


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture
def keyring_mock(test_key):
    """Mock keyring for CLI tests."""
    _store: dict = {}

    def get_password(service, account):
        return _store.get((service, account))

    def set_password(service, account, value):
        _store[(service, account)] = value

    def delete_password(service, account):
        _store.pop((service, account), None)

    with (
        patch("keyring.get_password", side_effect=get_password),
        patch("keyring.set_password", side_effect=set_password),
        patch("keyring.delete_password", side_effect=delete_password),
    ):
        yield _store


class TestInit:
    def test_init_creates_store(self, runner, keyring_mock, tmp_path):
        from secrets_mcp.cli import main
        result = runner.invoke(main, ["init"])
        assert result.exit_code == 0, result.output
        store_file = tmp_path / "secrets-mcp" / "store.json.enc"
        assert store_file.exists()

    def test_init_twice_fails(self, runner, keyring_mock, tmp_path):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        result = runner.invoke(main, ["init"])
        assert result.exit_code == 2

    def test_init_force_overwrites(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        result = runner.invoke(main, ["init", "--force"])
        assert result.exit_code == 0

    def test_init_force_reset_starts_fresh(self, runner, keyring_mock, tmp_path):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        result = runner.invoke(main, ["init", "--force-reset"])
        assert result.exit_code == 0
        store_file = tmp_path / "secrets-mcp" / "store.json.enc"
        assert store_file.exists()
