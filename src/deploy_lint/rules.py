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
_GHA_WORKFLOW_CALL_IF_RE = re.compile(
    r"^\s*if:\s*.*github\.event_name\s*==\s*['\"]workflow_call['\"]"
)
_GHA_RUN_RE = re.compile(r"^(\s*)(?:-\s*)?run:\s*(.*)$")
_GHA_SCALAR_ARGS_RE = re.compile(r'(?<!\w)"\$ARGS"|"\$\{ARGS\}"')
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
    has_workflow_call = "workflow_call:" in source
    if not any(re.match(r"^permissions\s*:", ln) for ln in lines):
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
    in_run = False
    run_indent = 0
    for idx, ln in enumerate(lines, start=1):
        in_run, run_indent, handled = _step_gha_run(path, idx, ln, in_run, run_indent, findings)
        if not handled:
            findings.extend(_check_gha_line(path, idx, ln, has_workflow_call))
    return findings


def _step_gha_run(
    path: Path, idx: int, ln: str, in_run: bool, run_indent: int, findings: list[Finding]
) -> tuple[bool, int, bool]:
    if in_run:
        if not ln.strip():
            return True, run_indent, True
        if len(ln) - len(ln.lstrip()) > run_indent:
            if _GHA_SCALAR_ARGS_RE.search(ln):
                findings.append(_gha007_finding(path, idx))
            return True, run_indent, True
    rm = _GHA_RUN_RE.match(ln)
    if not rm:
        return False, 0, False
    indent = len(rm.group(1))
    val = rm.group(2).strip()
    if val.startswith(("|", ">")):
        return True, indent, False
    if _GHA_SCALAR_ARGS_RE.search(val):
        findings.append(_gha007_finding(path, idx))
    return False, 0, False


def _gha007_finding(path: Path, line: int) -> Finding:
    return Finding(
        rule="GHA007",
        severity=Severity.ERROR,
        path=path,
        line=line,
        col=1,
        message=(
            'Scalar "$ARGS" passes all CLI flags as one argv token; '
            'use a Bash array ARGS=(...) and "${ARGS[@]}"'
        ),
    )


def _check_gha_line(path: Path, idx: int, ln: str, has_workflow_call: bool) -> list[Finding]:
    findings: list[Finding] = []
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
    if has_workflow_call and _GHA_WORKFLOW_CALL_IF_RE.match(ln):
        findings.append(
            Finding(
                rule="GHA006",
                severity=Severity.ERROR,
                path=path,
                line=idx,
                col=1,
                message=(
                    "Reusable workflow job checks github.event_name == 'workflow_call' "
                    "(false on external PRs); check github.repository instead"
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


def _dispatch_file_checks(path: Path, source: str, *, run_external: bool) -> list[Finding]:
    name = path.name.lower()
    posix = path.as_posix().lower()
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return _check_dockerfile(path, source)
    if ("docker-compose" in name or name in {"compose.yml", "compose.yaml"}) and name.endswith(
        (".yml", ".yaml")
    ):
        return _check_compose(path, source)
    if "nginx" in posix and name.endswith(".conf"):
        return _check_nginx(path, source)
    if "/.github/workflows/" in posix and name.endswith((".yml", ".yaml")):
        out = _check_gha(path, source)
        return [*out, *_run_actionlint(path)] if run_external else out
    if name.endswith(".sh") or "/.githooks/" in posix:
        out = _check_shell(path, source)
        return [*out, *_run_shellcheck(path)] if run_external else out
    return []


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
    findings.extend(_dispatch_file_checks(path, source, run_external=run_external))
    return filter_suppressed(findings, supps)
