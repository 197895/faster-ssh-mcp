from __future__ import annotations

import os
import sys

from .server import McpServer


def main() -> int:
    if not sys.flags.utf8_mode:
        os.execv(
            sys.executable,
            [sys.executable, "-X", "utf8", "-m", "fast_ssh_mcp", *sys.argv[1:]],
        )

    server = McpServer()
    server.serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
