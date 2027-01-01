"""Tests for deploy-lint rules."""

from __future__ import annotations

from pathlib import Path

from deploy_lint.rules import check_file


def _rules(tmp_path: Path, rel: str, content: str) -> list[str]:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return [f.rule for f in check_file(p, run_external=False)]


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


def test_gha006_workflow_call_event_name(tmp_path: Path) -> None:
    bad = (
        "permissions:\n  contents: read\non:\n  workflow_call:\n"
        "jobs:\n  t:\n    if: github.event_name == 'workflow_call'\n"
        "    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
    )
    assert "GHA006" in _rules(tmp_path, ".github/workflows/reusable.yml", bad)

    clean = (
        "permissions:\n  contents: read\non:\n  workflow_call:\n"
        "jobs:\n  t:\n    if: github.repository != 'org/repo'\n"
        "    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
    )
    assert "GHA006" not in _rules(tmp_path, ".github/workflows/reusable.yml", clean)


def test_gha007_scalar_args(tmp_path: Path) -> None:
    bad = (
        "permissions:\n  contents: read\non: [push]\n"
        "jobs:\n  t:\n    runs-on: ubuntu-latest\n"
        '    steps:\n      - run: tool "$ARGS"\n'
    )
    assert "GHA007" in _rules(tmp_path, ".github/workflows/ci.yml", bad)

    clean = (
        "permissions:\n  contents: read\non: [push]\n"
        "jobs:\n  t:\n    runs-on: ubuntu-latest\n"
        '    steps:\n      - run: tool "${ARGS[@]}"\n'
    )
    assert "GHA007" not in _rules(tmp_path, ".github/workflows/ci.yml", clean)
