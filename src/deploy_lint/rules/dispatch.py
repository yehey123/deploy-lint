"""File classification and check dispatch."""

from __future__ import annotations

from pathlib import Path

from deploy_lint.core import (
    Finding,
    Severity,
    check_artifacts,
    filter_suppressed,
    parse_suppressions,
)
from deploy_lint.rules.compose import _check_compose
from deploy_lint.rules.docker import _check_dockerfile
from deploy_lint.rules.gha import _check_gha
from deploy_lint.rules.nginx import _check_nginx
from deploy_lint.rules.shell import _check_shell
from deploy_lint.rules.tools import _run_actionlint, _run_shellcheck

_SOURCE_OR_TEXT_SUFFIXES = frozenset(
    {"py", "pyi", "go", "ts", "tsx", "js", "jsx", "json", "md", "txt", "rst", "toml", "yaml", "yml"}
)


def _is_dockerfile_name(name: str) -> bool:
    if name == "dockerfile" or name.endswith(".dockerfile"):
        return True
    if not name.startswith("dockerfile."):
        return False
    return name.rsplit(".", 1)[1] not in _SOURCE_OR_TEXT_SUFFIXES


def is_deploy_file(path: Path) -> bool:
    """Return True if path is a Dockerfile, Compose, Nginx, GHA workflow, or shell script."""
    name = path.name.lower()
    posix = path.as_posix().lower()
    return (
        _is_dockerfile_name(name)
        or ("docker-compose" in name and name.endswith((".yml", ".yaml")))
        or name in {"compose.yml", "compose.yaml"}
        or name.endswith(".sh")
        or "/.githooks/" in posix
        or ("/.github/workflows/" in posix and name.endswith((".yml", ".yaml")))
        or ("nginx" in posix and name.endswith(".conf"))
    )


def _dispatch_file_checks(path: Path, source: str, *, run_external: bool) -> list[Finding]:
    name = path.name.lower()
    posix = path.as_posix().lower()
    if _is_dockerfile_name(name):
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
