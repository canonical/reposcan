# Contributing

## Changelog

Pull requests affecting `src/` or `action.yml` must update `CHANGELOG.md` to be
merged into `main`.

## How-to: release

Open a pull request on `main` that:

1. Renames `## Unreleased` in `CHANGELOG.md` to `## <version> - <YYYY-MM-DD>`
   and adds a new, empty `## Unreleased` above it.
1. Sets `version` in `pyproject.toml` to the new version.

Once the PR is merged, CI will tag the commit on `main` as `v<version>`.

## How-to: run the CI tests locally

### Install tox

The tests, lint, and type checks run through `tox` and its `tox-uv` plugin.
Install them from the `requirements/dev.txt` lockfile:

```
uv venv
source .venv/bin/activate
uv pip install --require-hashes -r requirements/dev.txt
```

`--require-hashes` causes the install to fail if any package in the file is
missing a hash. We recommend NOT using `uvx` and `uv tool install`, as they
ignore the hashes.

### Run the checks

Run `tox list` to see the defined test environments.

Run `tox` to run the default test environments.

Run `tox run -e <name>` to run a specific test environment.

### Update a lockfile

Each `requirements/*.txt` is compiled from the `.in` file with the same name. To
add a dependency, edit the `.in` file and rerun the command at the top of the
`.txt` file. Add `--upgrade` to that command to update the pins to the latest
available versions.
