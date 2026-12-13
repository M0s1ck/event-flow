#!/usr/bin/env python3
"""Fail when a GitHub Actions workflow uses a mutable action reference.

Tags and branch names can be repointed by the action owner. Pin third-party
actions to a full 40-character commit SHA; local actions (./...) and
docker:// references are intentionally out of scope.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

USES = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+)")
PINNED = re.compile(r"@[0-9a-f]{40}$")


def main() -> int:
    workflows = sorted(Path(".github/workflows").glob("*.y*ml"))
    if not workflows:
        print("No workflow files found; nothing to check.", file=sys.stderr)
        return 0

    failed = False
    for workflow in workflows:
        for number, line in enumerate(workflow.read_text(encoding="utf-8").splitlines(), 1):
            match = USES.match(line)
            if not match:
                continue
            ref = match.group(1).split("#", 1)[0].strip()
            if ref.startswith("./") or ref.startswith("docker://"):
                continue
            if not PINNED.search(ref):
                print(f"UNPINNED {workflow}:{number}: {ref}", file=sys.stderr)
                failed = True

    if failed:
        print(
            "Pin every external action to a full commit SHA, e.g. "
            "'uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'.",
            file=sys.stderr,
        )
        return 1

    print("All external GitHub Actions references are pinned to 40-character commit SHAs.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
