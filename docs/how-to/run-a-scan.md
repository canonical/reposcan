# Run a scan

`reposcan scan <types> <path>` runs one or more scan types against a repository
directory. The scan catalog and each scan's tools are in the
[scans reference](../reference/scans.md).

## Choose a scan type

```
reposcan scan secrets  ./repo    # leaked credentials (trufflehog)
reposcan scan sast     ./repo    # static analysis (semgrep)
reposcan scan iac      ./repo    # infrastructure-as-code (checkov)
reposcan scan workflow ./repo    # CI/CD workflows (zizmor, poutine)
reposcan scan sca      ./repo    # dependency vulnerabilities (trivy, grype, govulncheck)
```

Run `reposcan scan --help` for the option list.

## Run several scans at once

Give more than one scan type, comma-separated, to run them in a single backend
session and consolidate the results:

```
reposcan scan sast,secrets,iac ./repo        # three scans, one report
reposcan scan all ./repo                     # every scan type
```

The meta-name `all` expands to every scan type. All findings merge into a single
SARIF report; duplicate findings are deduped and annotated with each tool that
reported them.

## Read the exit code

Security scans use the exit code to report the outcome, so they fit into
pipelines:

- `0`: no unsuppressed finding met the severity threshold.
- `3`: at least one unsuppressed finding met the severity threshold.
- `1`: a scan or tool error.
- `2`: a usage error (unknown scan, bad path, or an output file that already
  exists).

Set the threshold with `--fail-on note|warning|error|none`. The default is
`note`. For example, `--fail-on error` still reports warnings but does not exit
`3` for them. `--fail-on none` prevents findings from causing exit `3`; scan
and usage errors still return `1` or `2`.

## Choose the output format

By default reposcan prints a concise table to stdout, capped at a row limit.
`--format json` prints the SARIF instead, and `-o` writes it to a file:

```
reposcan scan sast ./repo                        # table on stdout
reposcan scan sast ./repo --format json          # SARIF JSON on stdout
reposcan scan sast ./repo -o out.sarif           # SARIF JSON in a file
reposcan scan sast ./repo > report.txt           # the table, redirected
```

A file always receives SARIF, so `--format` only affects stdout. Two table
options tune the stdout view:

- `--limit N` (`-n`) sets the maximum rows shown (the rest are counted in a log
  line).
- `--wrap N` sets the maximum lines a long cell may wrap across (default 4;
  `--wrap 1` keeps each cell to a single clipped line).

To look at a report you already saved, use
[`render`](../reference/commands.md#render) rather than re-running the scan.

## Record a scan

`--db FILE` records the analysis in a database as well as, or instead of,
emitting a report:

```
reposcan scan sast ./repo --db history.db                # record only
reposcan scan sast ./repo -o out.sarif --db history.db   # emit and record
```

`-o` and `--db` are independent.

## Pass scan-specific options

Some scans take their own options. The `secrets` scan, for example, chooses
between git-history and working-tree mode and can limit the history depth. If
`--mode` is not specified, it scans the git history reachable from HEAD if the
directory is a git repository, and it scans the directory in file-system mode
otherwise:

```
reposcan scan secrets ./repo --mode filesystem
reposcan scan secrets ./repo --mode history --depth 500
```

## Related tasks

- Select where the tools run: [choose a backend](select-a-backend.md).
- Use a published tool image: [use a published image](use-a-published-image.md).
