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


class TestAdd:
    def test_add_secret(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        result = runner.invoke(main, ["add", "MY_TOKEN"], input="abc123\n")
        assert result.exit_code == 0

    def test_add_invalid_name(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        result = runner.invoke(main, ["add", "lowercase"], input="value\n")
        assert result.exit_code != 0

    def test_add_duplicate_fails(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        runner.invoke(main, ["add", "MY_TOKEN"], input="abc\n")
        result = runner.invoke(main, ["add", "MY_TOKEN"], input="xyz\n")
        assert result.exit_code != 0

    def test_add_duplicate_force_succeeds(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        runner.invoke(main, ["add", "MY_TOKEN"], input="abc\n")
        result = runner.invoke(main, ["add", "--force", "MY_TOKEN"], input="xyz\n")
        assert result.exit_code == 0

    def test_add_empty_value_fails(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        result = runner.invoke(main, ["add", "MY_TOKEN"], input="\n")
        assert result.exit_code != 0


class TestRm:
    def test_rm_existing(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        runner.invoke(main, ["add", "MY_TOKEN"], input="abc\n")
        result = runner.invoke(main, ["rm", "MY_TOKEN"])
        assert result.exit_code == 0

    def test_rm_missing_fails(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        result = runner.invoke(main, ["rm", "NOPE"])
        assert result.exit_code == 1


class TestList:
    def test_list_names(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        runner.invoke(main, ["add", "BETA"], input="b\n")
        runner.invoke(main, ["add", "ALPHA"], input="a\n")
        result = runner.invoke(main, ["list"])
        assert result.exit_code == 0
        assert result.output.strip() == "ALPHA\nBETA"

    def test_list_json(self, runner, keyring_mock):
        import json
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        runner.invoke(main, ["add", "MY_TOKEN"], input="x\n")
        result = runner.invoke(main, ["list", "--json"])
        assert result.exit_code == 0
        assert json.loads(result.output) == ["MY_TOKEN"]

    def test_list_empty(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        result = runner.invoke(main, ["list"])
        assert result.exit_code == 0
        assert result.output.strip() == ""


class TestGet:
    def test_get_piped_stdout(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        runner.invoke(main, ["add", "MY_TOKEN"], input="abc123\n")
        # CliRunner stdout is not a real TTY, so get should print value
        result = runner.invoke(main, ["get", "MY_TOKEN"])
        assert result.exit_code == 0
        assert result.output.strip() == "abc123"

    def test_get_missing_fails(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        result = runner.invoke(main, ["get", "NOPE"])
        assert result.exit_code == 1

    def test_get_tty_refuses_without_flag(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        from unittest.mock import patch, MagicMock
        runner.invoke(main, ["init"])
        runner.invoke(main, ["add", "MY_TOKEN"], input="abc123\n")
        tty_stdout = MagicMock()
        tty_stdout.isatty.return_value = True
        with patch("secrets_mcp.cli.sys") as mock_sys:
            mock_sys.stdout = tty_stdout
            mock_sys.exit.side_effect = lambda code: (_ for _ in ()).throw(SystemExit(code))
            result = runner.invoke(main, ["get", "MY_TOKEN"])
        assert result.exit_code != 0


class TestLog:
    def test_log_empty(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        result = runner.invoke(main, ["log"])
        assert result.exit_code == 0

    def test_log_raw(self, runner, keyring_mock):
        import json
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        runner.invoke(main, ["add", "MY_TOKEN"], input="x\n")
        runner.invoke(main, ["get", "MY_TOKEN"])
        result = runner.invoke(main, ["log", "--raw"])
        assert result.exit_code == 0
        # Should be valid JSONL
        for line in result.output.strip().splitlines():
            json.loads(line)


class TestDestroy:
    def test_destroy_removes_store_and_key(self, runner, keyring_mock, tmp_path):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        result = runner.invoke(main, ["destroy", "--yes"])
        assert result.exit_code == 0
        store_file = tmp_path / "secrets-mcp" / "store.json.enc"
        assert not store_file.exists()

    def test_destroy_requires_yes(self, runner, keyring_mock):
        from secrets_mcp.cli import main
        runner.invoke(main, ["init"])
        result = runner.invoke(main, ["destroy"])
        assert result.exit_code != 0
