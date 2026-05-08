import re
import sys
from typing import NoReturn

import click

from secrets_mcp.exceptions import (
    KeychainError,
    KeyMissingError,
    SecretNotFoundError,
    StoreMissingError,
)
from secrets_mcp.keychain import delete_key, generate_key, get_key, set_key
from secrets_mcp.store import (
    _store_path,
    delete_secret,
    get_secret,
    init_store,
    list_names,
    set_secret,
)
from secrets_mcp.audit import log_access, read_log

NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def _exit(msg: str, code: int) -> NoReturn:
    click.echo(msg, err=True)
    sys.exit(code)


def _load_key() -> bytes:
    try:
        return get_key()
    except KeyMissingError as e:
        _exit(str(e), 2)
    except KeychainError as e:
        _exit(str(e), 3)
    raise AssertionError("unreachable")


def _is_stdout_tty() -> bool:
    return sys.stdout.isatty()


def _validate_name(name: str) -> None:
    if not NAME_RE.match(name):
        raise click.ClickException("invalid name — must match [A-Z][A-Z0-9_]*")


@click.group()
@click.version_option(package_name="secrets-mcp")
def main():
    """Encrypted secrets for Claude Code sessions."""


@main.command()
@click.option("--force", is_flag=True, help="Overwrite existing store (re-generate key).")
@click.option("--force-reset", is_flag=True, help="Delete store and key, start fresh.")
@click.option("--rotate-key", is_flag=True, help="New key, re-encrypt existing store.")
def init(force, force_reset, rotate_key):
    """Initialize the encrypted store and Keychain key."""
    store_path = _store_path()

    if force_reset:
        if store_path.exists():
            store_path.unlink()
        delete_key()
        force = True

    if rotate_key:
        old_key = _load_key()
        from secrets_mcp.store import _load_raw, _save_raw
        store = _load_raw(old_key, store_path)
        new_key = generate_key()
        set_key(new_key)
        _save_raw(new_key, store, store_path)
        click.echo("Key rotated and store re-encrypted.")
        return

    new_key = generate_key()
    try:
        init_store(new_key, force=force)
    except FileExistsError as e:
        _exit(str(e), 2)

    set_key(new_key)
    click.echo(
        "Store initialized. macOS will prompt for Keychain access — click 'Always Allow'."
    )


@main.command()
@click.argument("name")
@click.option("--force", is_flag=True, help="Overwrite if exists.")
def add(name, force):
    """Add a secret (value prompted, input hidden)."""
    _validate_name(name)
    key = _load_key()
    value = click.prompt(f"Value for {name}", hide_input=True)
    if not value:
        _exit("value cannot be empty", 1)
    if not force:
        try:
            get_secret(key, name)
            _exit(f"secret '{name}' already exists — use --force to overwrite", 1)
        except SecretNotFoundError:
            pass
    try:
        set_secret(key, name, value)
        click.echo(f"Added {name}.")
    except StoreMissingError as e:
        _exit(str(e), 2)


@main.command()
@click.argument("name")
@click.option("--yes", is_flag=True, help="No-op; for script compat.")
def rm(name, yes):
    """Remove a secret."""
    key = _load_key()
    try:
        delete_secret(key, name)
        click.echo(f"Removed {name}.")
    except SecretNotFoundError as e:
        _exit(str(e), 1)
    except StoreMissingError as e:
        _exit(str(e), 2)


@main.command("list")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON array.")
def list_cmd(as_json):
    """List secret names (values never shown)."""
    key = _load_key()
    try:
        names = list_names(key)
    except StoreMissingError as e:
        _exit(str(e), 2)
    if as_json:
        import json
        click.echo(json.dumps(names))
    else:
        for name in names:
            click.echo(name)


@main.command()
@click.argument("name")
@click.option("--unsafe-stdout", is_flag=True, help="Print to TTY (unsafe).")
def get(name, unsafe_stdout):
    """Print a secret value to stdout (pipe-safe; refuses TTY by default)."""
    if _is_stdout_tty() and not unsafe_stdout:
        _exit(
            f"refusing to print to a terminal — use: secrets-mcp get {name} | pbcopy\n"
            "or pass --unsafe-stdout to override.",
            1,
        )
    key = _load_key()
    try:
        value = get_secret(key, name)
        log_access("get_secret", name)
        click.echo(value, nl=False)
    except SecretNotFoundError as e:
        _exit(str(e), 1)
    except StoreMissingError as e:
        _exit(str(e), 2)


@main.command()
@click.option("--raw", is_flag=True, help="Emit raw JSONL instead of pretty output.")
def log(raw):
    """Show the secret access audit log."""
    entries = read_log()
    if not entries:
        if not raw:
            click.echo("(no entries)")
        return
    if raw:
        import json
        for entry in entries:
            click.echo(json.dumps(entry))
    else:
        for entry in entries:
            ts = entry.get("ts", "?")
            tool = entry.get("tool", "?")
            secret = entry.get("secret", "?")
            argv0 = entry.get("argv0")
            via = f" via {argv0}" if argv0 else ""
            click.echo(f"{ts}  {tool}({secret}){via}")


@main.command()
@click.option("--yes", is_flag=True, required=True, help="Confirm deletion of store and key.")
def destroy(yes):
    """Delete the encrypted store and remove the Keychain key."""
    store_path = _store_path()
    if store_path.exists():
        store_path.unlink()
    delete_key()
    click.echo("Store and Keychain entry deleted.")
