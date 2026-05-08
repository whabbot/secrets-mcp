# secrets-mcp

Encrypted secret storage for Claude Code. Secrets are AES-256-GCM encrypted on disk; the key lives in macOS Keychain. When Claude isn't running, the store is an opaque encrypted blob.

## Install

```bash
cd /path/to/secrets-mcp
uv tool install --editable .
```

## Quick start

```bash
# 1. Initialize (generates key, stores in Keychain)
secrets-mcp init

# 2. Register with Claude Code (loads in every session)
claude mcp add secrets -s user -- secrets-mcp-server

# 3. Add secrets
secrets-mcp add GITHUB_TOKEN
secrets-mcp add OPENAI_API_KEY

# 4. List (names only — values never shown)
secrets-mcp list
```

## Usage from Claude Code

**List secrets:**
> "What secrets do I have?"

**Use a secret in a command (recommended):**
> "Use my GITHUB_TOKEN to run `gh pr list`"

Claude calls `run_with_secrets(["gh", "pr", "list"], ["GITHUB_TOKEN"])` — the token never appears in the transcript.

**Get a secret value (use sparingly):**
> "What is my OPENAI_API_KEY?"

Claude calls `get_secret("OPENAI_API_KEY")` — value appears in the conversation.

## CLI reference

| Command | Description |
|---|---|
| `secrets-mcp init` | Create store and Keychain key |
| `secrets-mcp add NAME` | Add a secret (hidden input) |
| `secrets-mcp rm NAME` | Remove a secret |
| `secrets-mcp list` | List secret names |
| `secrets-mcp get NAME \| pbcopy` | Copy a secret to clipboard |
| `secrets-mcp log` | Show access audit log |
| `secrets-mcp destroy --yes` | Delete store and Keychain key |

## Threat model

Secrets are AES-256-GCM encrypted at rest; the encryption key is stored in macOS Keychain (protected by your login session). Both must be compromised together for an attacker to read your secrets. During a Claude Code session, decrypted values live only in the MCP server process memory. The agent cannot add, remove, or modify secrets — it can only read them. Every read is logged to `~/.local/share/secrets-mcp/access.log`.

## Troubleshooting

**"store missing — run 'secrets-mcp init'"**
Run `secrets-mcp init` before starting Claude Code.

**Two Keychain prompts on first use**
The CLI (`secrets-mcp`) and server (`secrets-mcp-server`) are separate binaries; macOS authorizes each independently. Click "Always Allow" both times — this only happens once per binary.

**Backup / portability**
The encrypted store file alone is not portable (the key is in this machine's Keychain). To migrate to a new machine: `secrets-mcp init` then re-add your secrets.
