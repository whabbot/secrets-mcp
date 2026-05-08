import os
import subprocess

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


@mcp.tool()
def list_secret_names() -> list[str]:
    """List the names of all stored secrets. Values are never returned."""
    return list_names(get_key())


@mcp.tool()
def get_secret(name: str) -> str:
    """Return a secret value by name.

    IMPORTANT: Prefer run_with_secrets when you only need to pass the secret
    to a subprocess — that keeps the value out of the conversation transcript.
    Use this tool only when you genuinely need the value itself.
    """
    value = store_get_secret(get_key(), name)
    log_access("get_secret", name)
    return value


_MAX_OUTPUT = 256 * 1024  # 256 KB per stream


def _truncate(s: str, label: str) -> tuple[str, bool]:
    encoded = s.encode()
    if len(encoded) <= _MAX_OUTPUT:
        return s, False
    truncated = encoded[:_MAX_OUTPUT].decode(errors="replace")
    n = len(encoded) - _MAX_OUTPUT
    return truncated + f"\n[...truncated {n} bytes of {label}]", True


@mcp.tool()
def run_with_secrets(
    argv: list[str],
    secret_names: list[str],
    cwd: str | None = None,
    stdin: str | None = None,
    timeout_s: int = 60,
) -> dict:
    """Run a subprocess with named secrets injected as environment variables.

    Prefer this over get_secret — the secret values never appear in the
    conversation transcript, only the subprocess output does.

    The subprocess inherits the full parent environment (PATH, HOME, etc.) plus
    the requested secrets. Other sensitive vars already in the parent environment
    are also passed through; this is intentional so that tools like gh and aws
    work without extra configuration.

    Args:
        argv: Command and arguments as a list (no shell expansion). Must be non-empty.
        secret_names: Names of secrets to inject as env vars.
        cwd: Working directory for the subprocess (default: current dir).
        stdin: Optional string to pass to the process on stdin.
        timeout_s: Timeout in seconds (default 60).

    Returns:
        dict with stdout, stderr, exit_code, truncated keys.
    """
    if not argv:
        raise ValueError("argv must be non-empty")
    key = get_key()
    env = dict(os.environ)
    for name in secret_names:
        env[name] = store_get_secret(key, name)  # raises SecretNotFoundError if missing
        log_access("run_with_secrets", name, argv0=argv[0])

    try:
        proc = subprocess.run(
            argv,
            env=env,
            cwd=cwd,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            shell=False,
        )
        stdout, trunc_out = _truncate(proc.stdout, "stdout")
        stderr, trunc_err = _truncate(proc.stderr, "stderr")
        return {
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": proc.returncode,
            "truncated": trunc_out or trunc_err,
        }
    except subprocess.TimeoutExpired:
        # subprocess.run() kills and waits on the child before re-raising
        return {
            "stdout": "",
            "stderr": f"subprocess timed out after {timeout_s}s",
            "exit_code": -1,
            "truncated": False,
        }


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
