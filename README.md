# fast-ssh-mcp

An SSH MCP server for Coding Agent, with a persistent AsyncSSH connection pool.

## Installation

### Codex

```powershell
codex mcp add fast-ssh-mcp -- uvx --from "git+https://github.com/<github-user>/fast-ssh-mcp.git@<version>" fast-ssh-mcp
```

### Claude Code

```powershell
claude mcp add --transport stdio fast-ssh-mcp -- uvx --from "git+https://github.com/<github-user>/fast-ssh-mcp.git@<version>" fast-ssh-mcp
```
