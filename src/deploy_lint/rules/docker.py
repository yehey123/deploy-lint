from __future__ import annotations

import re
from pathlib import Path
from typing import Final

from deploy_lint.core import Finding, Severity

_FLOATING_TAG_RE: Final[re.Pattern[str]] = re.compile(
    r"^FROM\s+(?:--platform=\S+\s+)?(?P<img>[^\s@]+?)(?::(?P<tag>[^\s]+))?(?:\s+AS\s+\S+)?$",
    re.IGNORECASE,
)


_MIGRATION_CMD_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(alembic\s+upgrade|migrate\s+up|prisma\s+migrate\s+deploy|manage\.py\s+migrate)\b",
    re.IGNORECASE,
)


def _check_dockerfile_tag(path: Path, idx: int, stripped: str) -> list[Finding]:
    fm = _FLOATING_TAG_RE.match(stripped)
    if not fm or "@" in stripped:
        return []
    tag = (fm.group("tag") or "latest").lower()
    if tag in {"latest", "alpine", "slim"} or tag.endswith(("-alpine", "-slim")):
        msg = f"Floating base image tag `{fm.group('img')}:{tag}`; pin digest or patch"
        return [
            Finding(
                rule="DKR004", severity=Severity.WARNING, path=path, line=idx, col=1, message=msg
            )
        ]
    return []


def _check_dockerfile_line(path: Path, idx: int, raw: str) -> list[Finding]:
    findings: list[Finding] = []
    stripped = raw.strip()
    upper = stripped.upper()
    if (upper.startswith("CMD ") or upper.startswith("ENTRYPOINT ")) and _MIGRATION_CMD_RE.search(
        stripped
    ):
        msg = "DB migration runs in container CMD/ENTRYPOINT (unsafe with >1 replica)"
        findings.append(
            Finding(rule="DKR002", severity=Severity.ERROR, path=path, line=idx, col=1, message=msg)
        )
    if "--only=production" in stripped:
        msg = "Deprecated `npm ci --only=production`; use `npm ci --omit=dev`"
        findings.append(
            Finding(rule="DKR003", severity=Severity.ERROR, path=path, line=idx, col=1, message=msg)
        )
    if upper.startswith("CMD ") and '"npm"' in stripped and '"start"' in stripped:
        msg = '`CMD ["npm", "start"]` swallows SIGTERM; invoke `node` directly'
        findings.append(
            Finding(rule="DKR003", severity=Severity.ERROR, path=path, line=idx, col=1, message=msg)
        )
    if "apt-get install" in stripped and "--no-install-recommends" not in stripped:
        msg = "`apt-get install` without `--no-install-recommends` bloats image"
        findings.append(
            Finding(
                rule="DKR004", severity=Severity.WARNING, path=path, line=idx, col=1, message=msg
            )
        )
    findings.extend(_check_dockerfile_tag(path, idx, stripped))
    return findings


def _check_dockerfile(path: Path, source: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = source.splitlines()
    from_indices = [idx for idx, ln in enumerate(lines) if ln.strip().upper().startswith("FROM ")]
    final_start = from_indices[-1] if from_indices else 0
    final_lines = lines[final_start:]

    if from_indices and not any(ln.strip().upper().startswith("USER ") for ln in final_lines):
        findings.append(
            Finding(
                rule="DKR001",
                severity=Severity.ERROR,
                path=path,
                line=final_start + 1,
                col=1,
                message="Final Docker stage has no `USER` directive (container runs as root)",
            )
        )
    if from_indices and not any(
        ln.strip().upper().startswith("HEALTHCHECK ") for ln in final_lines
    ):
        findings.append(
            Finding(
                rule="DKR005",
                severity=Severity.WARNING,
                path=path,
                line=final_start + 1,
                col=1,
                message="Final Docker stage defines no `HEALTHCHECK`",
            )
        )
    for idx, raw in enumerate(lines, start=1):
        findings.extend(_check_dockerfile_line(path, idx, raw))
    return findings
