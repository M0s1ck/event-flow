#!/usr/bin/env python3
"""Fail on actionable HIGH/CRITICAL vulnerabilities in Trivy JSON reports.

A vulnerability is actionable when its severity is HIGH or CRITICAL and the
report contains a fixed version. Unfixed and unknown-severity findings stay in
the saved report for manual triage but do not fail the build.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

ACTIONABLE = {"HIGH", "CRITICAL"}


def main(paths: list[str]) -> int:
    if not paths:
        print("usage: check_supply_chain.py <trivy-json> [<trivy-json> ...]", file=sys.stderr)
        return 2

    total = 0
    severities: Counter[str] = Counter()
    actionable: list[tuple[str, str, str, str, str, str, str]] = []

    for name in paths:
        path = Path(name)
        if not path.is_file():
            print(f"MISSING {path}", file=sys.stderr)
            return 2
        data = json.loads(path.read_text(encoding="utf-8"))
        for result in data.get("Results") or []:
            target = result.get("Target") or "<unknown>"
            for vuln in result.get("Vulnerabilities") or []:
                total += 1
                severity = (vuln.get("Severity") or "UNKNOWN").upper()
                severities[severity] += 1
                fixed = (vuln.get("FixedVersion") or "").strip()
                if severity in ACTIONABLE and fixed:
                    actionable.append(
                        (
                            path.name,
                            target,
                            vuln.get("VulnerabilityID") or "?",
                            vuln.get("PkgName") or "?",
                            vuln.get("InstalledVersion") or "?",
                            fixed,
                            severity,
                        )
                    )

    summary = ", ".join(f"{key}={severities[key]}" for key in sorted(severities)) or "none"
    print(f"Scanned reports: {len(paths)}; vulnerabilities: {total} ({summary}).")

    if actionable:
        for report, target, vuln_id, package, installed, fixed, severity in actionable:
            print(
                f"ACTIONABLE {severity} {vuln_id} {package} {installed} -> {fixed} "
                f"({report}:{target})",
                file=sys.stderr,
            )
        print("Upgrade the affected components or record a justified decision.", file=sys.stderr)
        return 1

    print("No actionable HIGH/CRITICAL vulnerabilities with a fixed version.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
