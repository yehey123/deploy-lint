"""Nginx configuration policy checks."""

from __future__ import annotations

from pathlib import Path

from deploy_lint.core import Finding, Severity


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
