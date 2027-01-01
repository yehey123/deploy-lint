from __future__ import annotations

import re
from pathlib import Path
from typing import Final

from deploy_lint.core import Finding, Severity

_SH_SET_E_RE: Final[re.Pattern[str]] = re.compile(r"^\s*set\s+-[a-zA-Z]*e")
_SH_PATH_VAR_RE: Final[re.Pattern[str]] = re.compile(
    r"""^\s*(?:(?:export|readonly)\s+)?(\w+)=(["']?)"""
    r"""([^\s"'$`;|&()]*/[^\s"'$`;|&()]+)\2\s*$"""
)


def _check_repeated_paths(path: Path, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    known: dict[str, re.Pattern[str]] = {}
    for idx, line in enumerate(lines, start=1):
        if line.lstrip().startswith("#"):
            continue
        for name, pattern in known.items():
            if m := pattern.search(line):
                findings.append(
                    Finding(
                        rule="SH003",
                        severity=Severity.WARNING,
                        path=path,
                        line=idx,
                        col=m.start() + 1,
                        message=f"Hardcoded path `{m.group()}` repeats `${name}`; use the variable",
                    )
                )
        if m := _SH_PATH_VAR_RE.match(line):
            known[m.group(1)] = re.compile(rf"(?<![\w.}}-]){re.escape(m.group(3))}(?![\w-])")
    return findings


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
    return [*findings, *_check_repeated_paths(path, lines)]
