"""Shell script policy checks."""

from __future__ import annotations

import re
from pathlib import Path

from deploy_lint.core import Finding, Severity

_SH_SET_E_RE = re.compile(r"^\s*set\s+-[a-zA-Z]*e")


def _check_shell(path: Path, source: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = source.splitlines()
    if not any(_SH_SET_E_RE.match(ln) for ln in lines):
        findings.append(
            Finding(
                rule="SH001",
                severity=Severity.ERROR,
                path=path,
                line=1,
                col=1,
                message="Shell script missing `set -e` / `set -eu` / `set -euo pipefail`",
            )
        )
    if "mktemp" in source and "trap " not in source:
        findings.append(
            Finding(
                rule="SH002",
                severity=Severity.WARNING,
                path=path,
                line=1,
                col=1,
                message="Script uses `mktemp` without a `trap ... EXIT` cleanup handler",
            )
        )
    return findings
