# deploy-lint

Deployment and infrastructure quality gate covering **Dockerfiles**, **Docker Compose**, **Nginx**, **GitHub Actions YAML**, and **Shell scripts / git hooks**.
Orchestrates `shellcheck` & `actionlint` (when available) plus zero-dependency static policy rules (`DKR001–005`, `CMP001–004`, `NGX001–004`, `GHA001–003`, `GHA006–007`, `SH001–002`).
