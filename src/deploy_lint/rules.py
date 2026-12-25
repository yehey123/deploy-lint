"""Static policy checks + optional specialist tool runners for deploy-lint."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from deploy_lint.core import (
    Finding,
    Severity,
    check_artifacts,
    filter_suppressed,
    parse_suppressions,
)

_FLOATING_TAG_RE = re.compile(
    r"^FROM\s+(?:--platform=\S+\s+)?(?P<img>[^\s@]+?)(?::(?P<tag>[^\s]+))?(?:\s+AS\s+\S+)?$",
    re.IGNORECASE,
)
_MIGRATION_CMD_RE = re.compile(
    r"\b(alembic\s+upgrade|migrate\s+up|prisma\s+migrate\s+deploy|manage\.py\s+migrate)\b",
    re.IGNORECASE,
)
_FALLBACK_SECRET_RE = re.compile(
    r"\$\{[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*:-[^}]+\}"
)
_COMPOSE_IMG_RE = re.compile(r"^\s*image:\s*['\"]?([^\s'\"#]+)['\"]?")
_GHA_UNTRUSTED_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits)\."
)
_GHA_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)")
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_SH_SET_E_RE = re.compile(r"^\s*set\s+-[a-zA-Z]*e")


def is_deploy_file(path: Path) -> bool:
    """Return True if path is a Dockerfile, Compose, Nginx, GHA workflow, or shell script."""
    name = path.name.lower()
    posix = path.as_posix().lower()
    return (
        name == "dockerfile"
        or name.startswith("dockerfile.")
        or name.endswith(".dockerfile")
        or ("docker-compose" in name and name.endswith((".yml", ".yaml")))
        or name in {"compose.yml", "compose.yaml"}
        or name.endswith(".sh")
        or "/.githooks/" in posix
        or ("/.github/workflows/" in posix and name.endswith((".yml", ".yaml")))
        or ("nginx" in posix and name.endswith(".conf"))
    )


def _check_dockerfile(path: Path, source: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = source.splitlines()
    from_indices = [idx for idx, ln in enumerate(lines) if ln.strip().upper().startswith("FROM ")]
    final_start = from_indices[-1] if from_indices else 0
    final_lines = lines[final_start:]

    has_user = any(ln.strip().upper().startswith("USER ") for ln in final_lines)
    if from_indices and not has_user:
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

    has_healthcheck = any(ln.strip().upper().startswith("HEALTHCHECK ") for ln in final_lines)
    if from_indices and not has_healthcheck:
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
        stripped = raw.strip()
        upper = stripped.upper()
        if (
            upper.startswith("CMD ") or upper.startswith("ENTRYPOINT ")
        ) and _MIGRATION_CMD_RE.search(stripped):
            findings.append(
                Finding(
                    rule="DKR002",
                    severity=Severity.ERROR,
                    path=path,
                    line=idx,
                    col=1,
                    message=(
                        "DB migration runs in container CMD/ENTRYPOINT (unsafe with >1 replica)"
                    ),
                )
            )
        if "--only=production" in stripped:
            findings.append(
                Finding(
                    rule="DKR003",
                    severity=Severity.ERROR,
                    path=path,
                    line=idx,
                    col=1,
                    message="Deprecated `npm ci --only=production`; use `npm ci --omit=dev`",
                )
            )
        if upper.startswith("CMD ") and '"npm"' in stripped and '"start"' in stripped:
            findings.append(
                Finding(
                    rule="DKR003",
                    severity=Severity.ERROR,
                    path=path,
                    line=idx,
                    col=1,
                    message='`CMD ["npm", "start"]` swallows SIGTERM; invoke `node` directly',
                )
            )
        if "apt-get install" in stripped and "--no-install-recommends" not in stripped:
            findings.append(
                Finding(
                    rule="DKR004",
                    severity=Severity.WARNING,
                    path=path,
                    line=idx,
                    col=1,
                    message="`apt-get install` without `--no-install-recommends` bloats image",
                )
            )
        fm = _FLOATING_TAG_RE.match(stripped)
        if fm and "@" not in stripped:
            tag = (fm.group("tag") or "latest").lower()
            if tag in {"latest", "alpine", "slim"} or tag.endswith(("-alpine", "-slim")):
                findings.append(
                    Finding(
                        rule="DKR004",
                        severity=Severity.WARNING,
                        path=path,
                        line=idx,
                        col=1,
                        message=(
                            f"Floating base image tag `{fm.group('img')}:{tag}`; "
                            "pin digest or patch"
                        ),
                    )
                )
    return findings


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


def _check_nginx(path: Path, source: str) -> list[Finding]:
    findings: list[Finding] = []
    low = source.lower()
    if "server_tokens off" not in low:
        findings.append(
            Finding(
                rule="NGX001",
                severity=Severity.ERROR,
                path=path,
                line=1,
                col=1,
                message="Nginx config missing `server_tokens off;`",
            )
        )
    if "client_max_body_size" not in low:
        findings.append(
            Finding(
                rule="NGX002",
                severity=Severity.WARNING,
                path=path,
                line=1,
                col=1,
                message="Nginx config missing `client_max_body_size` (defaults to 1 MB)",
            )
        )
    if "x-content-type-options" not in low:
        findings.append(
            Finding(
                rule="NGX003",
                severity=Severity.WARNING,
                path=path,
                line=1,
                col=1,
                message="Nginx config missing `X-Content-Type-Options: nosniff` header",
            )
        )
    if "proxy_pass" in low and "x-forwarded-proto" not in low:
        findings.append(
            Finding(
                rule="NGX004",
                severity=Severity.WARNING,
                path=path,
                line=1,
                col=1,
                message="Nginx `proxy_pass` missing `X-Forwarded-Proto` header",
            )
        )
    return findings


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


def check_file(path: Path, *, run_external: bool = True) -> list[Finding]:
    """Run all applicable deploy-lint checks on *path*."""
    try:
        source = path.read_text(encoding="utf-8")
    except OSError:
        return []

    supps, malformed = parse_suppressions(source)
    findings: list[Finding] = [
        Finding(
            rule="SUPP001",
            severity=Severity.ERROR,
            path=path,
            line=ln,
            col=1,
            message=msg,
        )
        for ln, msg in malformed
    ]
    findings.extend(check_artifacts(path, source, "HYG001"))

    name = path.name.lower()
    posix = path.as_posix().lower()
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        findings.extend(_check_dockerfile(path, source))
    elif ("docker-compose" in name or name in {"compose.yml", "compose.yaml"}) and name.endswith(
        (".yml", ".yaml")
    ):
        findings.extend(_check_compose(path, source))
    elif "nginx" in posix and name.endswith(".conf"):
        findings.extend(_check_nginx(path, source))
    elif "/.github/workflows/" in posix and name.endswith((".yml", ".yaml")):
        findings.extend(_check_gha(path, source))
        if run_external:
            findings.extend(_run_actionlint(path))
    elif name.endswith(".sh") or "/.githooks/" in posix:
        findings.extend(_check_shell(path, source))
        if run_external:
            findings.extend(_run_shellcheck(path))

    return filter_suppressed(findings, supps)
