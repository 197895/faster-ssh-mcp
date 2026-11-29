"""Test the native MCP executable, optionally after offline wheel installation.

Requires Python 3.11+ and only the standard library. Does not access SSH hosts
or upload artifacts. Temporary wheel installations use --no-index --no-deps.
"""

import argparse
import asyncio
from email.parser import BytesParser
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import venv
import zipfile

from check_release import check_release

EXPECTED_TOOLS = {
    "ssh_exec", "ssh_view", "ssh_create", "ssh_apply_patch", "ssh_grep", "ssh_glob",
    "ssh_read_image", "ssh_scp", "ssh_sync", "ssh_copy", "ssh_start_session",
    "ssh_ensure_session", "ssh_read_session", "ssh_write_session", "ssh_stop_session",
    "ssh_list_sessions", "ssh_forward", "ssh_list_forwards", "ssh_stop_forward",
}


def inspect_wheel(wheel: Path, version: str) -> None:
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        metadata_names = [name for name in names if name.endswith(".dist-info/METADATA")]
        if len(metadata_names) != 1:
            raise ValueError("Expected exactly one wheel METADATA file.")
        metadata = BytesParser().parsebytes(archive.read(metadata_names[0]))
        if metadata["Name"] != "faster-ssh-mcp" or metadata["Version"] != version:
            raise ValueError("Wheel name or version does not match the release manifests.")
        if metadata.get_all("Requires-Dist"):
            raise ValueError("The wheel must have no Python runtime dependencies.")
        wheel_info = archive.read(metadata_names[0].removesuffix("METADATA") + "WHEEL").decode()
        if "Root-Is-Purelib: false" not in wheel_info or "-none-any" in wheel_info:
            raise ValueError("Expected a platform-specific native wheel.")
        binaries = [
            name for name in names
            if ".data/scripts/" in name
            and name.rsplit("/", 1)[-1] in {"faster-ssh-mcp", "faster-ssh-mcp.exe"}
        ]
        if len(binaries) != 1:
            raise ValueError("The wheel must install exactly one native executable.")
        with archive.open(binaries[0]) as stream:
            magic = stream.read(4)
        native_magic = {b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe"}
        if not (magic.startswith(b"MZ") or magic in native_magic):
            raise ValueError("The wheel entry point is not a native executable.")
        if not any(name.endswith("/licenses/LICENSE") for name in names):
            raise ValueError("The wheel must include its MIT license.")
    print(f"Wheel contents verified: {wheel.name}")


async def verify_protocol(binary: Path, version: str, work: Path) -> None:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    env["FASTER_SSH_STATE_DIR"] = str(work / "sessions")
    process = await asyncio.create_subprocess_exec(
        str(binary), cwd=work, env=env, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    stderr = asyncio.create_task(process.stderr.read())

    async def send(message: dict) -> None:
        process.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
        await process.stdin.drain()

    async def request(ident: int, method: str, params: dict) -> dict:
        await send({"jsonrpc": "2.0", "id": ident, "method": method, "params": params})
        while True:
            line = await asyncio.wait_for(process.stdout.readline(), timeout=15)
            if not line:
                raise RuntimeError("MCP exited before responding.")
            message = json.loads(line)
            if message.get("id") == ident:
                if "error" in message:
                    raise RuntimeError(message["error"])
                return message["result"]

    try:
        result = await request(1, "initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "package-smoke-test", "version": "1"},
        })
        info = result["serverInfo"]
        if info["name"] != "faster-ssh-mcp" or info["version"] != version:
            raise ValueError(f"Unexpected MCP identity: {info}")
        await send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = await request(2, "tools/list", {})
        names = {tool["name"] for tool in tools["tools"]}
        if names != EXPECTED_TOOLS:
            raise ValueError(f"Unexpected MCP tools: {sorted(names)}")
        result = await request(3, "tools/call", {
            "name": "ssh_list_sessions", "arguments": {"include_exited": False},
        })
        payload = result.get("structuredContent")
        if payload is None:
            payload = json.loads(next(item["text"] for item in result["content"] if item["type"] == "text"))
        if result.get("isError") or not payload.get("ok") or payload["count"] != 0:
            raise ValueError(f"Unexpected fresh-session result: {payload}")
        print(f"MCP verified: faster-ssh-mcp {version}, {len(names)} tools, local call successful")
    finally:
        process.stdin.close()
        try:
            await asyncio.wait_for(process.wait(), timeout=3)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()
        errors = await stderr
        if errors:
            print(errors.decode("utf-8", errors="replace"), file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--binary", type=Path)
    source.add_argument("--wheel-dir", type=Path)
    args = parser.parse_args()
    version = check_release()
    with tempfile.TemporaryDirectory(prefix="faster-ssh-package-") as directory:
        root = Path(directory)
        work = root / "work"
        work.mkdir()
        if args.binary:
            binary = args.binary.resolve(strict=True)
        else:
            wheels = sorted(args.wheel_dir.resolve(strict=True).glob("*.whl"))
            if len(wheels) != 1:
                raise ValueError(f"Expected one wheel for this runner, found {len(wheels)}.")
            inspect_wheel(wheels[0], version)
            virtualenv = root / "venv"
            venv.EnvBuilder(with_pip=True).create(virtualenv)
            scripts = virtualenv / ("Scripts" if os.name == "nt" else "bin")
            python = scripts / ("python.exe" if os.name == "nt" else "python")
            subprocess.run([
                str(python), "-m", "pip", "--isolated", "install", "--no-index", "--no-deps",
                "--disable-pip-version-check", str(wheels[0]),
            ], cwd=work, check=True, timeout=60)
            binary = scripts / ("faster-ssh-mcp.exe" if os.name == "nt" else "faster-ssh-mcp")
        result = subprocess.run(
            [str(binary), "--version"], cwd=work, check=True,
            capture_output=True, text=True, timeout=15,
        )
        if result.stdout.strip() != f"faster-ssh-mcp {version}":
            raise ValueError(f"Unexpected executable version: {result.stdout!r}")
        asyncio.run(verify_protocol(binary, version, work))


if __name__ == "__main__":
    main()
