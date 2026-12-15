# Scans

Each scan runs one or more tools against a repository and consolidates their
output into a single SARIF report. Where several tools contribute, their
findings are merged and de-duplicated, and each finding is annotated with the
tools that reported it.

Scans run via `reposcan scan` and exit `0` (nothing at or above `--fail-on`),
`3` (a finding at or above `--fail-on`), `1` (internal error), or `2` (usage
error). All accept the shared output options (`-o`, `--db`, `-f/--format`,
`-n/--limit`, `--wrap`); see [commands](commands.md).

## secrets

Leaked credentials, via trufflehog. Emits SARIF. Options:

- `--mode <history|filesystem>`: scan the git history or only the working-tree
  files. When unset, it uses history for a git repository and the filesystem
  otherwise (so a non-git directory is scanned rather than failing).
- `--depth <N>`: in history mode, scan only the most recent N commits (default:
  all).
- `--all-refs`: scan the commits of every git ref (other branches, tags,
  remote-tracking refs), not just the commits reachable from HEAD. The
  ignorefile is only read from the working tree. Only relevant in history mode.

## sast

Static analysis of source code, via semgrep. Emits SARIF.

## iac

Infrastructure-as-code checks, via checkov. Emits SARIF.

## workflow

CI/CD workflow auditing, via zizmor and poutine. Emits SARIF.

## sca

Dependency vulnerabilities, via trivy, grype, and govulncheck. Emits SARIF.
govulncheck applies only to Go modules and is skipped on other repositories.
This scan resolves dependencies first and accepts `--allow-code-execution` and
`--include-dev-dependencies`.

### Check whether govulncheck contributed

`govulncheck` is optional. If it cannot load a Go module, the scan can
continue with Trivy and Grype. A successful `reposcan scan` exit does not
mean all three tools ran successfully.

For Go modules that use cgo, check the scan's stderr for `skipping govulncheck`
or `govulncheck did not run`. Package-loading errors can mean the scan
environment lacks a C compiler or native build dependencies. These dependencies
must be available in the backend where the scanner runs, not just on the host.
See [Use a published image](../how-to/use-a-published-image.md) for container
image options.

If you saved JSON output, examine the `govulncheck` entry under `runs[].invocations`:

```sh
jq '.runs[].invocations[]? | select(.properties["reposcan:tool"] == "govulncheck") | {exitCode, executionSuccessful}' report.sarif
```

An `executionSuccessful` value of `false` means this invocation did not
succeed; no matching entry means the report has no recorded invocation for
that tool. Neither should be read as a clean govulncheck result.
