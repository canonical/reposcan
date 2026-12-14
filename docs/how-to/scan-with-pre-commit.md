# Scan with pre-commit

The repository ships two [pre-commit](https://pre-commit.com) hooks that you can
use in any repository's `.pre-commit-config.yaml`. The hooks run scans and/or
generate an SBOM before every commit, blocking the commit when a finding is
reported.

- `reposcan-scan` runs security scans (defaults to `all`).
- `reposcan-sbom` generates a CycloneDX software bill of materials.

The hooks run serially and always execute (`always_run: true`), regardless of
which files changed.

## Prerequisites

- [pre-commit](https://pre-commit.com/#install) installed on the host.
- A container runtime for the tools: Docker or LXD. The hooks use the published
  tool image by default, so no tools need to be installed on the host. To run
  without a container, install the tools with `reposcan bootstrap` and add
  `--backend local` (see [select a backend](select-a-backend.md)).
- Outbound network access during the first run: reposcan pulls the tool image
  and the scanners download their rulesets.

## Basic usage

Add reposcan to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/canonical/reposcan
    rev: v0.2.1
    hooks:
      - id: reposcan-scan
      - id: reposcan-sbom
```

Install the hooks and test them:

```shell
pre-commit install
pre-commit run --all-files
```

The hooks run against the repository root (`.` is passed automatically). When a
scan finds something, reposcan prints a table of findings and exits with a
non-zero code so that pre-commit blocks the commit. The SBOM hook always exits
`0`: an inventory is not a pass/fail check.

## Read the exit code

| Code | Meaning                                                             |
| ---- | ------------------------------------------------------------------- |
| `0`  | The scan ran and found nothing at or above the threshold.           |
| `3`  | The scan ran and found one or more findings at/above the threshold. |
| `1`  | A scan or tool error (network down, tool crash, etc.).              |
| `2`  | A usage error (missing arguments, output file already exists).      |

By default `--fail-on` is `note`, so **any** finding blocks the commit. Change
the threshold with `--fail-on` (see [Findings threshold](#findings-threshold)).

## Choosing scans

By default `reposcan-scan` runs `all` scan types. To run a subset, override
`args` and give a comma-separated list of scan types plus the path. You may also
override the default file types to run on by using pre-commit's `files`,
`exclude`, `types`, `types_or`, `exclude_types` options. Note that you must also
override the `always_run` option.

```yaml
repos:
  - repo: https://github.com/canonical/reposcan
    rev: v0.2.1
    hooks:
      # Run workflow scan
      - id: reposcan-scan
        alias: reposcan-scan-workflow
        args: [workflow, .]
        files: ^\.github/workflows/.*\.ya?ml$
        always_run: false
        # Run secrets scan
      - id: reposcan-scan
        alias: reposcan-scan-secrets
        args: [secrets, .]
```

Each `alias` makes the hook id unique so that pre-commit accepts multiple
instances of the same hook. See the [scans reference](../reference/scans.md)
for what each type covers.

## Findings threshold

`--fail-on` controls the severity at or above which a finding blocks the commit.
The levels, from lowest to highest, are `note`, `warning`, and `error`.

```yaml
repos:
  - repo: https://github.com/canonical/reposcan
    rev: v0.2.1
    hooks:
      - id: reposcan-scan
        args: [all, ., "--fail-on", "warning"]
```

With `--fail-on warning`, `note`-level findings appear in the output but do not
block the commit. Set it to `none` to report findings but never fail:

```yaml
- id: reposcan-scan
  args: [all, ., "--fail-on", "none"]
```

If you want to see the findings but never block a commit, set `--fail-on none`
and use `verbose: true` so the table always prints even when the hook passes.

## Pass scan-specific options

Some scans accept their own options. Pass them after the scan type and path.
For example, to limit the `secrets` scan to the working tree and skip git
history:

```yaml
- id: reposcan-scan
  alias: reposcan-scan-secrets-fs
  args: [secrets, ., "--mode", "filesystem"]
```

For `sca` and `sbom`, you can include development dependencies or allow code
execution during resolution:

```yaml
- id: reposcan-sbom
  args: [., "--include-dev-dependencies", "--allow-code-execution"]
```

Use the `alias` key whenever you define the same hook more than once, or
pre-commit will reject the configuration.

## Suppress false positives

reposcan's ignorefile (`.reposcan-ignore` at the repository root, configured
per project) suppresses known false positives. The scan hook reads it
automatically. See [ignore false positives](ignore-findings.md) for the file
format and for tool-native suppression options (`# nosemgrep`,
`# zizmor: ignore[...]`, etc.).

## Skip the SBOM

The SBOM hook is optional. Include only the hooks you need:

```yaml
repos:
  - repo: https://github.com/canonical/reposcan
    rev: v0.2.1
    hooks:
      - id: reposcan-scan # security scans only
```

## Use a custom backend or image

Pass `--backend` or `--image` to override the defaults at the hook level:

```yaml
- id: reposcan-scan
  args: [all, ., "--backend", "local", "--image", "build"]
```

The default backend is `auto` (Docker, then LXD, then local). The default image
is `canonical`, the published tool image. See [select a backend](select-a-backend.md)
and [use a published image](use-a-published-image.md).

## Performance

The scan hook runs every scan type in one session and takes a few minutes
on a cold cache (the first run downloads the tool image and rulesets).
Subsequent runs reuse the cached image. The SBOM hook is faster, typically
under 30 seconds.

Both hooks set `require_serial: true`, so they never run concurrently with
other hooks, this avoids resource contention with Docker or LXD.
