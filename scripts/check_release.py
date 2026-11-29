"""Validate package identity and version before building release artifacts."""

import argparse
import os
from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def check_release(tag: str = "") -> str:
    cargo = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    python = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = cargo["package"]["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("Release automation requires a stable X.Y.Z version.")
    if python["project"]["version"] != version:
        raise ValueError("Cargo.toml and pyproject.toml must declare the same version.")
    if cargo["package"]["name"] != "faster-ssh-mcp" or python["project"]["name"] != "faster-ssh-mcp":
        raise ValueError("Both package names must be faster-ssh-mcp.")
    if python["build-system"]["build-backend"] != "maturin":
        raise ValueError("The PyPI build backend must be maturin.")
    if python["tool"]["maturin"]["bindings"] != "bin":
        raise ValueError("The wheel must contain the native Rust binary.")
    if python["project"].get("dependencies"):
        raise ValueError("The application must not have Python runtime dependencies.")
    for name in ("LICENSE", "README.md", "AGENT.md"):
        if not (ROOT / name).is_file():
            raise ValueError(f"Missing release document: {name}")
    if tag and tag != f"v{version}":
        raise ValueError(f"Expected tag v{version}, got {tag!r}.")
    return version


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default=os.environ.get("RELEASE_TAG", ""))
    args = parser.parse_args()
    version = check_release(args.tag)
    if os.environ.get("PUBLISH_REQUESTED") == "true" and not args.tag:
        raise SystemExit("Publishing requires a vX.Y.Z tag matching the package version.")
    print(f"Release metadata verified: faster-ssh-mcp {version}")
