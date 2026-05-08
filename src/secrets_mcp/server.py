from mcp.server.fastmcp import FastMCP

from secrets_mcp.audit import log_access
from secrets_mcp.keychain import get_key
from secrets_mcp.store import (
    get_secret as store_get_secret,
    list_names,
)

mcp = FastMCP(
    "secrets",
    instructions=(
        "This server manages encrypted secrets. "
        "Prefer run_with_secrets over get_secret to keep values out of the conversation."
    ),
)


def _key() -> bytes:
    return get_key()


@mcp.tool()
def list_secret_names() -> list[str]:
    """List the names of all stored secrets. Values are never returned."""
    return list_names(_key())


@mcp.tool()
def get_secret(name: str) -> str:
    """Return a secret value by name.

    IMPORTANT: Prefer run_with_secrets when you only need to pass the secret
    to a subprocess — that keeps the value out of the conversation transcript.
    Use this tool only when you genuinely need the value itself.
    """
    value = store_get_secret(_key(), name)
    log_access("get_secret", name)
    return value


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
