from __future__ import annotations

import re
from pathlib import Path
from typing import Final

from deploy_lint.core import Finding, Severity

_FALLBACK_SECRET_RE: Final[re.Pattern[str]] = re.compile(
    r"\$\{[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*:-[^}]+\}"
)


_COMPOSE_IMG_RE: Final[re.Pattern[str]] = re.compile(r"^\s*image:\s*['\"]?([^\s'\"#]+)['\"]?")


def _check_compose(path: Path, source: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(source.splitlines(), start=1):
        if _FALLBACK_SECRET_RE.search(line):
            findings.append(
                Finding(
                    rule="CMP001",
                    severity=Severity.ERROR,
                    path=path,
                    line=idx,
                    col=1,
                    message=(
                        "Hardcoded fallback secret/password in compose env; "
                        "require explicit env var"
                    ),
                )
            )
        im = _COMPOSE_IMG_RE.match(line)
        if im:
            img = im.group(1)
            if "@" not in img and (":" not in img or img.endswith((":latest", ":alpine", ":slim"))):
                findings.append(
                    Finding(
                        rule="CMP002",
                        severity=Severity.WARNING,
                        path=path,
                        line=idx,
                        col=1,
                        message=f"Unpinned compose image `{img}`; pin a version tag or digest",
                    )
                )
    return findings
