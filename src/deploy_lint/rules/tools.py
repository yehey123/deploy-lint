"""Specialist tool runners for shellcheck and actionlint."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from deploy_lint.core import Finding, Severity


def _run_shellcheck(path: Path) -> list[Finding]:
    exe = shutil.which("shellcheck")
    if exe is None:
        return []
    proc = subprocess.run(
        [exe, "-f", "json1", "-S", "warning", str(path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if not proc.stdout.strip():
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    comments = data.get("comments", []) if isinstance(data, dict) else []
    return [
        Finding(
            rule=f"SC{c.get('code', 0)}",
            severity=Severity.ERROR if c.get("level") == "error" else Severity.WARNING,
            path=path,
            line=int(c.get("line", 1)),
            col=int(c.get("column", 1)),
            message=str(c.get("message", "")),
            source="shellcheck",
        )
        for c in comments
        if isinstance(c, dict)
    ]


def _run_actionlint(path: Path) -> list[Finding]:
    exe = shutil.which("actionlint")
    if exe is None:
        return []
    proc = subprocess.run(
        [exe, "-format", "{{json .}}", str(path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if not proc.stdout.strip():
        return []
    try:
        items = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    if not isinstance(items, list):
        return []
    return [
        Finding(
            rule=f"ACTIONLINT:{item.get('kind', 'check')}",
            severity=Severity.ERROR,
            path=path,
            line=int(item.get("line", 1)),
            col=int(item.get("column", 1)),
            message=str(item.get("message", "")),
            source="actionlint",
        )
        for item in items
        if isinstance(item, dict)
    ]
