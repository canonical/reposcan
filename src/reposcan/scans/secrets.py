# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""The secrets scan: find leaked credentials with trufflehog.

trufflehog emits one JSON object per finding (JSONL). This scan runs it over the
target -- the git history by default, or the working-tree files in filesystem mode
-- and turns each finding into a SARIF result.
"""

import hashlib
import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from reposcan.cli_kit import flag, option
from reposcan.execution.context import ExecutionContext
from reposcan.execution.process import ExecResult, Failure
from reposcan.scans import sarif
from reposcan.scans.base import SecurityScan
from reposcan.scans.model import ToolInvocation
from reposcan.tools.registry import TRUFFLEHOG

# trufflehog flags common to both modes: machine-readable output, no self-update.
_COMMON_ARGS = ["--json", "--no-update"]

# mode default. `invocations` resolves it to "history" for a git repo else "filesystem"
_AUTO = "auto"


class SecretsScan(SecurityScan):
    """Scan a repository for secrets with trufflehog.

    `mode` selects what trufflehog reads: "history" scans the full git history
    (catching secrets later removed); "filesystem" scans only the working tree. When it
    is not chosen, `invocations` picks 'history' for a git repository and 'filesystem'
    otherwise. `depth` limits a history scan to the most recent N commits, or None for
    all; it applies only in history mode. A history scan only reads the commits
    reachable from HEAD, unless `all_refs` is set.
    """

    name = "secrets"
    help = "Scan for leaked secrets with trufflehog."

    mode: str = option(
        choices=("history", "filesystem"),
        default=_AUTO,
        help="For secrets: scan git history or just the working tree.",
    )
    depth: int | None = option(
        convert=int,
        requires={"mode": "history"},
        help="For secrets history mode: scan only the most recent N commits.",
    )
    all_refs: bool = flag(
        requires={"mode": "history"},
        help="For secrets history mode: scan the commits of every ref, not just HEAD.",
    )

    def invocations(self, ctx: ExecutionContext, target: str) -> list[ToolInvocation]:
        """The single trufflehog invocation for `target` in the resolved mode.

        Args:
            ctx: The started context, used to detect a git repository.
            target: The repository path as seen in the execution context.

        Returns:
            One trufflehog invocation.
        """
        mode = self.mode
        if self.mode == _AUTO:
            result = ctx.run(["git", "-C", target, "rev-parse", "--git-dir"])
            is_git_repo = not isinstance(result, Failure) and result.exit_code == 0
            mode = "history" if is_git_repo else "filesystem"
        match mode:
            case "filesystem":
                args = ["filesystem", target, *_COMMON_ARGS]
            case "history":
                args = ["git", f"file://{target}", *_COMMON_ARGS]
                # trufflehog scans every ref by default, which would include other
                # branches, potentially ahead of the current branch.
                if not self.all_refs:
                    head = ctx.run(["git", "-C", target, "rev-parse", "HEAD"])
                    if not isinstance(head, Failure) and head.exit_code == 0:
                        args += ["--branch", head.stdout.strip()]
                if self.depth is not None:
                    args += ["--max-depth", str(self.depth)]
            case _:
                raise ValueError("Unexpected execution mode")
        return [ToolInvocation("trufflehog", args)]

    @contextmanager
    def history_target(
        self, ctx: ExecutionContext, target: str
    ) -> Iterator[str | Failure]:
        """Prepare an isolated mirror only when TruffleHog's refspecs collide."""
        if self.mode == "filesystem":
            yield target
            return
        refs = ctx.run(
            ["git", "-C", target, "for-each-ref", "--format=%(refname) %(objectname)"]
        )
        if isinstance(refs, Failure) or refs.exit_code != 0:
            yield target  # auto mode still handles non-Git directories
            return
        refmap = dict(line.split(" ", 1) for line in refs.stdout.splitlines() if line)
        collisions = [
            ref
            for ref in refmap
            if re.fullmatch(r"refs/pull/[0-9]+/(?:head|merge)", ref)
            and "refs/heads/" + ref.removeprefix("refs/") in refmap
        ]
        if not collisions:
            yield target
            return

        # TruffleHog combines heads/* and * when cloning a file:// repository.
        # Move the conflicting GitHub pull refs only in a private local mirror.
        # Both sets of commits remain reachable, without trusting source git config.
        namespace = "reposcan-pull"
        while any(
            ref == prefix or ref.startswith(prefix + "/")
            for ref in refmap
            for prefix in (f"refs/{namespace}", f"refs/heads/{namespace}")
        ):
            namespace += "-"
        temporary = ctx.run(["mktemp", "-d", "/tmp/reposcan-secrets.XXXXXXXX"])
        if isinstance(temporary, Failure) or temporary.exit_code != 0:
            yield Failure(reason="could not make a temporary secrets-scan directory")
            return
        work = temporary.stdout.strip()
        if not re.fullmatch(r"/tmp/reposcan-secrets\.[A-Za-z0-9]{8}", work):
            yield Failure(reason="unexpected temporary secrets-scan path")
            return
        mirror = f"{work}/repo.git"
        try:
            clone = ctx.run(
                ["git", "clone", "--mirror", "--no-local", "--", target, mirror]
            )
            if isinstance(clone, Failure) or clone.exit_code != 0:
                yield Failure(reason="could not make a private secrets-scan mirror")
                return
            transaction = []
            for ref in collisions:
                copy = ref.replace("refs/pull/", f"refs/{namespace}/", 1)
                transaction.extend(
                    (f"create {copy} {refmap[ref]}\n", f"delete {ref} {refmap[ref]}\n")
                )
            changed = ctx.run(
                ["git", "-C", mirror, "update-ref", "--stdin"],
                stdin="".join(transaction),
            )
            if isinstance(changed, Failure) or changed.exit_code != 0:
                yield Failure(reason="could not remap pull refs for the secrets scan")
                return
            yield mirror
        finally:
            ctx.run(["rm", "-rf", "--", work])

    def create_run(self, tool: str, output: ExecResult, target: str) -> sarif.SarifRun:
        """Create a SarifRun from command execution output.

        Args:
            tool: The scanner that produced `output` (trufflehog).
            output: The tool's result (JSONL findings on stdout).
            target: The scan root, used to normalize finding uris at ingestion.

        Returns:
            One SARIF run listing the findings.
        """
        findings = [
            _to_result(finding, tool, target)
            for finding in _parse_findings(output.stdout)
        ]
        return sarif.SarifRun.from_results(tool, TRUFFLEHOG.version, findings)


def _parse_findings(stdout: str) -> list[dict[str, Any]]:
    """The finding objects in trufflehog's JSONL `stdout`, skipping other lines."""
    findings = []
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            continue  # progress/log lines that are not findings
        if isinstance(obj, dict) and obj.get("DetectorName"):
            findings.append(obj)
    return findings


def _to_result(finding: dict[str, Any], scanner: str, target: str) -> sarif.SarifResult:
    """Build a SARIF finding from one trufflehog finding."""
    detector = finding.get("DetectorName", "unknown")
    verified = bool(finding.get("Verified"))
    uri, line = _finding_location(finding)
    message = f"{detector} secret detected" + (" (verified)" if verified else "")
    level = "error" if verified else "warning"
    result = sarif.SarifResult.build(
        detector, message, uri, line, scanner, target, level=level
    )
    # RawV2, where a detector sets it, is a more complete/unique form than Raw.
    secret = finding.get("RawV2") or finding.get("Raw") or ""
    if secret:
        digest = hashlib.sha256(secret.encode("utf-8", "surrogatepass")).hexdigest()
        # use sarif's 'name/vN' convention
        result.add_fingerprint("secretHash/v1", digest)
    return result


def _finding_location(finding: dict[str, Any]) -> tuple[str, int]:
    """The (file, line) of a finding, from whichever source metadata carries it."""
    data = finding.get("SourceMetadata", {}).get("Data", {})
    if isinstance(data, dict):
        for value in data.values():  # e.g. Git or Filesystem
            if isinstance(value, dict) and value.get("file"):
                return str(value["file"]), int(value.get("line") or 0)
    return "", 0
