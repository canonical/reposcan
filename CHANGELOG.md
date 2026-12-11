# Changelog

## Unreleased

### Added

- The GitHub Action takes an `artifact-name` input for the results artifact.
- The secrets scan takes `--all-refs` to scan the commits of every git ref.
- The GitHub Action takes a `pr-inline` input to post findings as inline PR
  comments.
- The database now records the suppression status of each finding (schema
  version >=1.1).
- `reposcan exec -C <DIR>` runs the command in a host directory (which is
  mounted read-only when run in a container backend).

### Changed

- By default, the secrets scan covers only the commits reachable from HEAD, not
  every git ref. A secret on another branch (potentially one that is ahead) used
  to be reported even when that branch's `.reposcan-ignore` suppressed it.
- The default published image points at a newer build.
- Database schema versions are now `major.minor`. Existing databases read as
  version 1.0.
- Findings suppressed with `.reposcan-ignore` are annotated as suppressed and
  retained in SARIF and database output. Previously, they were dropped.
- `reposcan exec` runs as the invoking host user, or as `--uid`. It used to run
  as root in container backends.
- `reposcan sbom` now merges the CPE and property bags of CycloneDX components.
- The GitHub Action prints all scan findings in the job log, so they can be
  reviewed without downloading the SARIF or enabling `pr-inline`.

### Fixed

- The GitHub Action no longer overwrites PR comments left by other workflows.
- The GitHub Action no longer posts a new PR comment on every run when the
  runner's `gh` is old. It now installs a pinned `gh` 2.69.0.
- `reposcan` no longer crashes on non-UTF-8 command output.
- The Trivy SBOM invocation now overrides `scanners`, so an in-repo `trivy.yaml`
  cannot toggle vulnerability scans during a `reposcan sbom` invocation.
- Suppressed findings (e.g., semgrep findings ignored with `# nosemgrep`) no
  longer trigger `--fail-on`, appear in tables, count toward the GitHub Action's
  summary, or get uploaded to code scanning.
- cdxgen no longer discards its whole SBOM when one dependency extractor fails.
  Its secure mode turned on `--fail-on-error`; the SBOM scan now passes
  `--no-fail-on-error`.

## 0.2.0 - 2026-08-28

### Added

- `reposcan scan`: runs secrets, static analysis, infrastructure-as-code, CI/CD
  workflow, and dependency vulnerability scans, and merges their findings into
  one SARIF report.
- `reposcan sbom`: generates a CycloneDX software bill of materials.
- `reposcan render`: prints a saved SARIF or CycloneDX report as a table.
- `--db`: records an analysis in a SQLite database.
- Scans run in ephemeral docker or lxd containers, or on the host with the local
  backend.
- `reposcan image`: builds the tool image and manages the local image cache. By
  default, the docker backend pulls a published image from ghcr.io.
- `reposcan tools` and `reposcan bootstrap`: list and install the pinned tools.
- `reposcan config`: stores persistent settings.
- `.reposcan-ignore` file: suppresses false positives.
- GitHub Action
- How-to for running in Launchpad CI.

### Changed

- The package and CLI are renamed from `repo-scanner` to `reposcan`.

## 0.1.0 - 2026-07-04

- First version, named `repo-scanner`, with an `exec` command.
