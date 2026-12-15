# Generate an SBOM

`reposcan sbom <path>` builds a CycloneDX software bill of materials for a
repository, running trivy, syft, and cdxgen and merging their components into
one de-duplicated inventory. An SBOM is an inventory rather than a pass/fail
check. The command exits `0` on success or `1` on a scan error.

```
reposcan sbom ./repo
```

Run `reposcan sbom --help` for the option list.

## Output formats

By default reposcan prints a component table to stdout. `--format json` prints
the CycloneDX instead, and `-o` writes it to a file:

```
reposcan sbom ./repo                             # table on stdout
reposcan sbom ./repo --format json               # CycloneDX JSON on stdout
reposcan sbom ./repo -o sbom.json                # CycloneDX JSON in a file
reposcan sbom ./repo --db history.db             # recorded in the database
```

A file always receives CycloneDX, so `--format` only affects stdout. `--db`
records the inventory in a database instead of, or as well as, writing a file;
see [run a scan](run-a-scan.md#record-a-history). `-n/--limit` and `--wrap` tune
the stdout table, as for `scan`.

## Dependency resolution options

`sbom` supports two dependency resolution options:

- `--include-dev-dependencies`: include development dependencies.
- `--allow-code-execution`: let dependency resolution build source packages when
  a lockfile is absent. This may run untrusted code, so it is off by default.

See also: [SBOM generation](../explanation/sbom-generation.md).

## Handle Maven rate limits

If Trivy fails while fetching Maven dependencies (HTTP 429), wait for the rate
limit to clear and retry without changing scan coverage. If you need an inventory
before then, explicitly disable Trivy's remote dependency lookups:

```
reposcan sbom ./repo --trivy-offline
```

This affects only Trivy, not Syft, cdxgen, or dependency resolution outside Trivy.
Trivy may omit dependencies that require remote metadata. RepoScan warns on
stderr that the resulting inventory may be incomplete; it never switches to
offline mode automatically.
