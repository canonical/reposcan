# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Tests for the secrets scan (reposcan.scans.secrets)."""

import hashlib
import json
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import cast

import pytest

from reposcan.execution.context import ExecutionContext
from reposcan.execution.local import LocalContext
from reposcan.execution.process import ExecResult, Failure
from reposcan.scans import sarif
from reposcan.scans.run import run_scan
from reposcan.scans.secrets import SecretsScan

_HEAD = "0123456789abcdef0123456789abcdef01234567"


class _FakeContext:
    """A context whose `git rev-parse` reports the given exit code (0 = a git repo)."""

    def __init__(self, git_dir_exit: int) -> None:
        self.git_dir_exit = git_dir_exit
        self.commands: list[list[str]] = []

    def run(self, command: list[str], **kwargs: object) -> ExecResult:
        self.commands.append(list(command))
        stdout = f"{_HEAD}\n" if self.git_dir_exit == 0 else ""
        return ExecResult(self.git_dir_exit, stdout, "")


def _ctx(git_dir_exit: int = 0) -> ExecutionContext:
    return cast(ExecutionContext, _FakeContext(git_dir_exit))


# Two trufflehog findings (git and filesystem metadata) plus a non-JSON log line.
_TRUFFLEHOG_OUTPUT = (
    json.dumps(
        {
            "SourceMetadata": {"Data": {"Git": {"file": "src/config.py", "line": 10}}},
            "DetectorName": "AWS",
            "Verified": True,
            "Raw": "AKIAEXAMPLE",
        }
    )
    + "\n"
    + "not json, a progress line trufflehog printed\n"
    + json.dumps(
        {
            "SourceMetadata": {"Data": {"Filesystem": {"file": "/scan/x/.env"}}},
            "DetectorName": "GitHub",
            "Verified": False,
            "Raw": "ghp_example",
        }
    )
    + "\n"
)


def test_invocations_choose_git_or_filesystem_by_mode() -> None:
    history = SecretsScan(mode="history").invocations(_ctx(), "/scan/acme")[0]
    assert history.tool == "trufflehog"
    assert history.args == [
        "git",
        "file:///scan/acme",
        "--json",
        "--no-update",
        "--branch",
        _HEAD,
    ]
    filesystem = SecretsScan(mode="filesystem").invocations(_ctx(), "/scan/acme")[0]
    assert filesystem.args == ["filesystem", "/scan/acme", "--json", "--no-update"]


def test_all_refs_scans_every_ref() -> None:
    fake = _FakeContext(git_dir_exit=0)
    scan = SecretsScan(mode="history", all_refs=True)
    invocation = scan.invocations(cast(ExecutionContext, fake), "/scan/acme")[0]
    assert invocation.args == ["git", "file:///scan/acme", "--json", "--no-update"]


def test_auto_mode_uses_history_for_a_git_repo_else_filesystem() -> None:
    git = SecretsScan()  # mode defaults to auto (not chosen)
    fake = _FakeContext(git_dir_exit=0)  # git rev-parse succeeds -> a git repo
    invocation = git.invocations(cast(ExecutionContext, fake), "/scan/acme")[0]
    assert invocation.args[0] == "git"
    assert fake.commands[0][:2] == ["git", "-C"]  # probed the target

    non_git = SecretsScan().invocations(_ctx(git_dir_exit=128), "/scan/x")[0]
    assert non_git.args[0] == "filesystem"


def test_explicit_mode_is_not_overridden_by_auto_detection() -> None:
    # mode was chosen, so a non-git target does not switch it to filesystem
    invocation = SecretsScan(mode="history").invocations(_ctx(git_dir_exit=128), "/x")[
        0
    ]
    assert invocation.args[0] == "git"


def test_history_depth_limits_the_commit_scan_and_filesystem_ignores_it() -> None:
    history = SecretsScan(mode="history", depth=50).invocations(_ctx(), "/scan/acme")[0]
    assert history.args[-2:] == ["--max-depth", "50"]
    # depth is a history-only option; a filesystem scan does not carry it.
    filesystem = SecretsScan(mode="filesystem", depth=50).invocations(_ctx(), "/x")[0]
    assert "--max-depth" not in filesystem.args


def test_create_run_turns_trufflehog_findings_into_sarif() -> None:
    run = SecretsScan().create_run(
        "trufflehog", ExecResult(0, _TRUFFLEHOG_OUTPUT, ""), "/scan/x"
    )
    findings = run.results()
    assert len(findings) == 2  # the log line was skipped

    aws, github = findings
    assert aws.rule_id == "AWS" and aws.level == "error"  # verified -> error
    assert aws.line == 10
    assert aws.scanners == ["trufflehog"]  # normalized on ingest
    assert github.rule_id == "GitHub" and github.level == "warning"  # unverified


def test_create_run_fingerprints_each_finding_by_its_secret() -> None:
    output = (
        json.dumps(
            {
                "SourceMetadata": {"Data": {"Git": {"file": "a.py", "line": 1}}},
                "DetectorName": "AWS",
                "Raw": "AKIAEXAMPLE",
                "RawV2": "AKIAEXAMPLE:secretpart",  # preferred when present
            }
        )
        + "\n"
        + json.dumps(
            {
                "SourceMetadata": {"Data": {"Git": {"file": "b.py", "line": 2}}},
                "DetectorName": "GitHub",
                "Raw": "ghp_example",  # no RawV2 -> Raw is hashed
            }
        )
        + "\n"
    )
    run = SecretsScan().create_run("trufflehog", ExecResult(0, output, ""), "/scan/x")
    aws, github = run.results()
    aws_hash = hashlib.sha256(b"AKIAEXAMPLE:secretpart").hexdigest()
    assert aws.result["fingerprints"] == {"secretHash/v1": aws_hash}
    assert github.result["fingerprints"]["secretHash/v1"] == (
        hashlib.sha256(b"ghp_example").hexdigest()
    )
    # the secret hash is a complete fingerprint, not a GitHub partialFingerprint
    assert "partialFingerprints" not in aws.result


def test_merge_runs_combines_findings_across_tool_runs() -> None:
    def one_finding(detector: str) -> str:
        data = {"SourceMetadata": {"Data": {"Git": {"file": "x.py"}}}}
        return json.dumps({**data, "DetectorName": detector}) + "\n"

    scan = SecretsScan()
    runs = [
        scan.create_run("trufflehog", ExecResult(0, one_finding("AWS"), ""), "/scan/x"),
        scan.create_run(
            "trufflehog", ExecResult(0, one_finding("GitHub"), ""), "/scan/x"
        ),
    ]
    merged = sarif.merge_runs(runs)
    assert len(merged.results()) == 2  # one from each run


@pytest.mark.parametrize("scanner_fails", [False, True])
def test_history_scan_preserves_both_colliding_refs(
    tmp_path: Path, scanner_fails: bool
) -> None:
    repo = tmp_path / "source"

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-C", str(repo), *args], text=True
        ).strip()

    repo.mkdir()
    git("init", "--initial-branch=main")
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.invalid")
    (repo / "fixture.txt").write_text("benign fixture\n", encoding="utf-8")
    git("add", "fixture.txt")
    git("commit", "-m", "branch tip")
    branch = git("rev-parse", "HEAD")
    git("branch", "pull/94/head")
    git("commit", "--allow-empty", "-m", "pull tip")
    pull = git("rev-parse", "HEAD")
    git("update-ref", "refs/pull/94/head", pull)
    git("reset", "--hard", branch)
    # Force selection of a different temporary namespace.
    git("update-ref", "refs/heads/reposcan-pull/other", branch)

    class ScanContext(LocalContext):
        def run(self, command: Sequence[str], **kwargs: object) -> ExecResult | Failure:
            if Path(command[0]).name != "trufflehog":
                return super().run(command, **kwargs)  # type: ignore[arg-type]
            assert "--trust-local-git-config" not in command
            assert "--branch" not in command
            self.mirror = Path(command[2].removeprefix("file://"))
            assert self.mirror != repo
            clone = tmp_path / "scan-clone"
            # Use the same additional fetch refspec as the pinned scanner.
            result = super().run(
                [
                    "git",
                    "clone",
                    "-c",
                    "remote.origin.fetch=+refs/*:refs/remotes/origin/*",
                    command[2],
                    str(clone),
                ]
            )
            assert isinstance(result, ExecResult)
            assert result.exit_code == 0, result.stderr
            fetched = super().run(
                ["git", "-C", str(clone), "for-each-ref", "--format=%(objectname)"]
            )
            assert isinstance(fetched, ExecResult)
            assert {branch, pull} <= set(fetched.stdout.splitlines())
            if scanner_fails:
                return ExecResult(1, "", "synthetic scanner failure")
            return ExecResult(
                0,
                json.dumps(
                    {
                        "DetectorName": "Fixture",
                        "SourceMetadata": {
                            "Data": {"Git": {"file": "fixture.txt", "line": 1}}
                        },
                    }
                ),
                "",
            )

    ctx = ScanContext()
    outcome = run_scan(
        SecretsScan(mode="history", all_refs=True), ctx, str(repo), "/unused"
    )
    if scanner_fails:
        assert isinstance(outcome, Failure)
        assert "synthetic scanner failure" in outcome.reason
    else:
        assert not isinstance(outcome, Failure)
        (finding,) = outcome.results()
        assert finding.uri == "fixture.txt"
        assert finding.result["partialFingerprints"]["primaryLocationLineHash"]
    assert not ctx.mirror.parent.exists()
    assert git("rev-parse", "refs/heads/pull/94/head") == branch
    assert git("rev-parse", "refs/pull/94/head") == pull
