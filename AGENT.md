# Install faster-ssh-mcp

Use your local AI client to work on remote servers over SSH. No agent needs to be installed on the server, and the MCP installation does not depend on this repository.

## Requirements

- Python 3.10+ and [uv](https://docs.astral.sh/uv/) (`uvx`).
- OpenSSH `ssh`, with working key or SSH agent authentication to your server.
- A published Rust release of `faster-ssh-mcp` on PyPI.

Prebuilt packages cover Windows x64, Linux x64/ARM64, and macOS Intel/Apple Silicon. Rust and Cargo are not required. File transfers and synchronization also need `scp` and `rsync`, respectively.

## Codex

```sh
codex mcp add faster-ssh-mcp -- uvx faster-ssh-mcp
```

Open `~/.codex/config.toml` (or `$CODEX_HOME/config.toml`) and enable parallel calls in the existing server entry:

```toml
[mcp_servers.faster-ssh-mcp]
command = "uvx"
args = ["faster-ssh-mcp"]
supports_parallel_tool_calls = true
```

Reload Codex or its IDE extension after editing. `mcp add` alone does not enable parallel calls.

## Claude Code

```sh
claude mcp add --scope user --transport stdio faster-ssh-mcp -- uvx faster-ssh-mcp
```

Restart Claude Code, then run `/mcp` to check the connection. Parallel dispatch is controlled by Claude Code; the Codex setting above does not apply.

## Other MCP clients

For Antigravity, DeepSeek Harness, or another MCP client, add a **stdio** server named `faster-ssh-mcp`, with command `uvx` and arguments `["faster-ssh-mcp"]`.

For clients that accept `mcpServers` JSON, merge this entry into your MCP settings:

```json
{
  "mcpServers": {
    "faster-ssh-mcp": {
      "command": "uvx",
      "args": ["faster-ssh-mcp"]
    }
  }
}
```

Enable the server in your client. Parallel-call settings depend on the client.

## Check and use

Check that the package starts:

```sh
uvx faster-ssh-mcp --version
```

Then ask your agent: "Use faster-ssh-mcp to run `pwd` on `my-server`." Replace `my-server` with your SSH host or an alias from `~/.ssh/config`.

- If the client cannot find `uvx`, set `command` to its absolute executable path.
- Interactive terminals remain open while the MCP process and SSH connection are alive. Restarting the MCP server does not restore them.
- Jump hosts are supported by command execution; native file and terminal tools currently require a direct SSH connection.

More details: [Codex configuration](https://learn.chatgpt.com/docs/config-file/config-reference) and [Claude Code MCP setup](https://code.claude.com/docs/en/mcp).
