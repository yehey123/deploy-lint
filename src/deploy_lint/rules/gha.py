from __future__ import annotations

import re
from pathlib import Path
from typing import Final

from deploy_lint.core import Finding, Severity

_GHA_UNTRUSTED_RE: Final[re.Pattern[str]] = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits)\."
)


_GHA_USES_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)"
)


_SHA40_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{40}$")


def _check_gha(path: Path, source: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = source.splitlines()
    has_permissions = any(re.match(r"^permissions\s*:", ln) for ln in lines)
    if not has_permissions:
        findings.append(
            Finding(
                rule="GHA001",
                severity=Severity.ERROR,
                path=path,
                line=1,
                col=1,
                message="Workflow missing top-level `permissions:` least-privilege declaration",
            )
        )
    for idx, ln in enumerate(lines, start=1):
        if _GHA_UNTRUSTED_RE.search(ln):
            findings.append(
                Finding(
                    rule="GHA002",
                    severity=Severity.ERROR,
                    path=path,
                    line=idx,
                    col=1,
                    message=(
                        "Untrusted `github.event.*` expression risks script injection; pass via env"
                    ),
                )
            )
        um = _GHA_USES_RE.match(ln)
        if um:
            action, ref = um.group(1), um.group(2)
            if not action.startswith("./") and not _SHA40_RE.match(ref):
                findings.append(
                    Finding(
                        rule="GHA003",
                        severity=Severity.WARNING,
                        path=path,
                        line=idx,
                        col=1,
                        message=f"Action `{action}@{ref}` is not pinned to a 40-char commit SHA",
                    )
                )
    return findings
