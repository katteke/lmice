#!/usr/bin/env python3
"""An integrated product knows nothing of LinuxMice.

Reads every components/*.toml with a [bridge] table, finds each product's
checkout on this device (the repo of its [[bridge.tool]] recipes) and fails
when "linuxmice" or "lmice" appears in a file git tracks there: its code,
docs, config or tests. The other direction (no product named in LinuxMice's
own code) is a test in LinuxMice's suite.

    python3 -I tools/integrations-check.py

Exit 0 when every checkout here is clean, 1 when one names LinuxMice, 2 when
the components could not be read. A product without a checkout on this
device is listed and skipped.
"""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATTERN = "linuxmice|lmice"


def checkouts() -> dict[str, Path]:
    found: dict[str, Path] = {}
    for path in sorted((ROOT / "components").glob("*.toml")):
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as error:
            raise SystemExit(f"{path.relative_to(ROOT)}: {error}") from error
        bridge = data.get("bridge")
        if not isinstance(bridge, dict):
            continue
        for tool in bridge.get("tool", []):
            repo = tool.get("repo", "")
            if repo:
                found.setdefault(repo, Path(repo).expanduser())
    return found


def main() -> int:
    try:
        repos = checkouts()
    except SystemExit as error:
        print(error, file=sys.stderr)
        return 2
    failed = False
    for shown, repo in repos.items():
        if not (repo / ".git").exists():
            print(f"{shown}: no checkout on this device, skipped")
            continue
        result = subprocess.run(
            ["git", "-C", str(repo), "grep", "-n", "-I", "-i", "-E", PATTERN],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if result.returncode == 1:
            print(f"{shown}: clean")
            continue
        if result.returncode != 0:
            print(f"{shown}: git grep failed: {result.stderr.strip()}", file=sys.stderr)
            failed = True
            continue
        failed = True
        lines = result.stdout.splitlines()
        print(f"{shown}: names LinuxMice in {len(lines)} line(s):")
        for line in lines:
            print(f"  {line}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
