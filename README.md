# faster-ssh-mcp

A better SSH MCP server for working with remote servers as if they were local.

## Features

| Capability | SSH (new connection) | faster-ssh-mcp (reused connection) |
| --- | --- | --- |
| Run a command | 650 ms | **34 ms** |
| Run 8 commands in parallel | 1,703 ms | **96 ms** |
| Create a 1 KiB file | 661 ms | **60 ms** |
| Read a 1 KiB file | 644 ms | **41 ms** |
| Built-in patch editing | ❌ | ✅ |
| Images viewable by AI clients | ❌ | ✅ |
| Interactive terminal | ❌ | ✅ |
| Ready-to-use AI tool interface | ❌ | ✅ |


## Installation

Ask your agent:

```text
Read AGENT.md in the GitHub repository 197895/faster-ssh-mcp, install the faster-ssh-mcp MCP server from PyPI, and enable parallel tool calls where supported by my client.
```

Or install manually with `uvx` once the Rust package is published to PyPI:

**Codex**

```sh
codex mcp add faster-ssh-mcp -- uvx faster-ssh-mcp
```

Then set `supports_parallel_tool_calls = true` in the existing `[mcp_servers.faster-ssh-mcp]` table in `~/.codex/config.toml` (or `$CODEX_HOME/config.toml`), and reload Codex. See the [Codex configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference).

**Claude Code**

```sh
claude mcp add --scope user --transport stdio faster-ssh-mcp -- uvx faster-ssh-mcp
```
