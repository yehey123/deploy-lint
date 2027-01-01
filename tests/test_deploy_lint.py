from __future__ import annotations

from pathlib import Path

from deploy_lint.core import Finding, Severity, filter_by_diff
from deploy_lint.rules import check_file, is_deploy_file


def _rules(tmp_path: Path, rel: str, content: str) -> list[str]:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return [f.rule for f in check_file(p, run_external=False)]


def test_dockerfile_names_are_classified() -> None:
    real = [
        "Dockerfile",
        "dockerfile",
        "Dockerfile.dev",
        "Dockerfile.prod",
        "api.Dockerfile",
        "api.dockerfile",
    ]
    for name in real:
        assert is_deploy_file(Path("svc") / name), name

    not_docker = [
        "dockerfile.py",
        "dockerfile.md",
        "dockerfile.go",
        "dockerfile.ts",
        "dockerfile.json",
        "dockerfile_utils.py",
    ]
    for name in not_docker:
        assert not is_deploy_file(Path("src") / name), name


def test_python_module_named_dockerfile_gets_no_dockerfile_rules(tmp_path: Path) -> None:
    source = "FROM python:3.14-slim\nRUN apt-get update && apt-get install -y curl\n"
    rules = _rules(tmp_path, "src/deploy_lint/rules/dockerfile.py", source)
    assert not [r for r in rules if r.startswith("DKR")]


def test_dockerfile_rules(tmp_path: Path) -> None:
    bad = (
        "FROM python:3.14-slim\n"
        "RUN apt-get update && apt-get install -y curl\n"
        'CMD ["sh", "-c", "alembic upgrade head && uvicorn app:app"]\n'
    )
    rules = _rules(tmp_path, "backend/Dockerfile", bad)
    assert {"DKR001", "DKR002", "DKR004", "DKR005"} <= set(rules)

    good = (
        "FROM python:3.14.2-slim@sha256:abcdef\n"
        "USER 65534:65534\n"
        "HEALTHCHECK CMD true\n"
        'CMD ["uvicorn", "app:app"]\n'
    )
    assert _rules(tmp_path, "good/Dockerfile", good) == []


def test_compose_nginx_gha_and_shell(tmp_path: Path) -> None:
    cmp_bad = (
        "services:\n  web:\n    image: nginx:alpine\n"
        "    environment:\n      JWT_SECRET: ${JWT_SECRET:-dev-secret}\n"
    )
    assert {"CMP001", "CMP002"} <= set(_rules(tmp_path, "docker-compose.yml", cmp_bad))

    ngx_bad = "server {\n  location / {\n    proxy_pass http://app:8000;\n  }\n}\n"
    assert {"NGX001", "NGX002", "NGX003", "NGX004"} <= set(
        _rules(tmp_path, "nginx/nginx.conf", ngx_bad)
    )

    gha_bad = (
        "name: CI\non: [pull_request]\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4\n"
        "      - run: echo ${{ github.event.pull_request.title }}\n"
    )
    assert {"GHA001", "GHA002", "GHA003"} <= set(
        _rules(tmp_path, ".github/workflows/ci.yml", gha_bad)
    )

    sh_bad = '#!/bin/sh\nf=$(mktemp)\necho hi > "$f"\n'
    assert {"SH001", "SH002"} <= set(_rules(tmp_path, "scripts/run.sh", sh_bad))


def test_shell_repeated_path(tmp_path: Path) -> None:
    head = 'set -e\nDIR=".agents/tasks"\n'
    bad = head + "bash -c '\n  P=\"read .agents/tasks/blueprint.md\"\n'\n"
    assert _rules(tmp_path, "bad.sh", bad) == ["SH003"]
    good = head + '# .agents/tasks is shared\nP="read $DIR/blueprint.md"\nQ=".agents/tasks-old"\n'
    assert _rules(tmp_path, "good.sh", good) == []
    assert _rules(tmp_path, "sub.sh", 'set -e\nT=/tmp\nls "${ROOT}/tmp" "$T"\n') == []


def test_filter_by_diff_keeps_file_level_findings(tmp_path: Path) -> None:
    changed_file = (tmp_path / "Dockerfile").resolve()
    unchanged_file = (tmp_path / "other" / "Dockerfile").resolve()
    changed = {changed_file: {5}}

    def finding(path: Path, line: int, rule: str) -> Finding:
        return Finding(rule=rule, severity=Severity.ERROR, path=path, line=line, col=1, message="m")

    findings = [
        finding(changed_file, 1, "FILE"),
        finding(changed_file, 3, "UNCHANGED_LINE"),
        finding(changed_file, 5, "CHANGED_LINE"),
        finding(unchanged_file, 1, "UNCHANGED_FILE"),
    ]

    kept = filter_by_diff(findings, changed)

    assert [f.rule for f in kept] == ["FILE", "CHANGED_LINE"]
