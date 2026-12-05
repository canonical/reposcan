# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Tests for the scan driver (reposcan.scans.run.run_scan)."""

import hashlib
from collections.abc import Mapping, Sequence

import reposcan.scans.run as run_module
from reposcan.execution.context import ExecutionContext
from reposcan.execution.process import ExecResult, Failure
from reposcan.scans import sarif
from reposcan.scans.analysis import ScanStatus, scan_status
from reposcan.scans.base import SecurityScan
from reposcan.scans.model import ToolInvocation
from reposcan.scans.run import run_sbom_scan, run_scan
from reposcan.scans.sbom import SbomScan


class _FakeContext:
    name = "fake"

    def __init__(self, result: ExecResult | Failure) -> None:
        self._result = result
        self.commands: list[list[str]] = []
        self.streamed: list[tuple[bool, bool]] = []
        self.cwds: list[str | None] = []
        self.envs: list[Mapping[str, str] | None] = []

    def start(self) -> Failure | None:
        return None

    def run(
        self,
        command: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        user: object | None = None,
        timeout: float | None = None,
        stream_stdout: bool = False,
        stream_stderr: bool = False,
        stdin: str | None = None,
    ) -> ExecResult | Failure:
        self.commands.append(list(command))
        self.streamed.append((stream_stdout, stream_stderr))
        self.cwds.append(cwd)
        self.envs.append(env)
        return self._result

    def stop(self) -> None:
        return None


class _FakeScan(SecurityScan):
    # Invokes one real registered tool so installed-path lookup resolves.
    name = "faux"

    def invocations(self, ctx: ExecutionContext, target: str) -> list[ToolInvocation]:
        return [ToolInvocation("trufflehog", ["--version"])]

    def create_run(self, tool: str, output: ExecResult, target: str) -> sarif.SarifRun:
        return sarif.SarifRun({"results": []})


class _Scan(SecurityScan):
    # A scan running the given invocations; records each ExecResult it parses.
    name = "faux"

    def __init__(self, invocations: list[ToolInvocation]) -> None:
        super().__init__()
        self._invocations = invocations
        self.seen: list[ExecResult] = []

    def invocations(self, ctx: ExecutionContext, target: str) -> list[ToolInvocation]:
        return self._invocations

    def create_run(self, tool: str, output: ExecResult, target: str) -> sarif.SarifRun:
        self.seen.append(output)
        return sarif.SarifRun({"results": []})


class _ScanWithFinding(SecurityScan):
    # create_run yields one finding at app.py:2 so run_scan has a finding to hash.
    name = "faux"

    def invocations(self, ctx: ExecutionContext, target: str) -> list[ToolInvocation]:
        return [ToolInvocation("trufflehog", ["--version"])]

    def create_run(self, tool: str, output: ExecResult, target: str) -> sarif.SarifRun:
        finding = sarif.SarifResult.build("R", "m", "app.py", 2, tool, target)
        return sarif.SarifRun.from_results(tool, "1.0", [finding])


def test_run_scan_adds_the_github_line_hash_to_every_scans_findings() -> None:
    # The fixed result stands in for the tool run and the source read (cat) alike, so
    # the finding's line 2 hashes to a primaryLocationLineHash. run_scan applies this to
    # every scan now -- there is no per-scan opt-out.
    ctx = _FakeContext(ExecResult(0, "import os\nSECRET = 'x'\n", ""))
    run = run_scan(_ScanWithFinding(), ctx, "/scan/acme", "/opt/reposcan")
    assert not isinstance(run, Failure)
    (finding,) = run.results()
    digest = hashlib.sha256(b"SECRET = 'x'").hexdigest()[:16]
    expected = f"{digest}:1"  # the first occurrence of that line in that file
    assert finding.result["partialFingerprints"]["primaryLocationLineHash"] == expected


def test_run_scan_runs_each_tool_at_its_installed_path_and_consolidates() -> None:
    ctx = _FakeContext(ExecResult(0, "", ""))
    run = run_scan(_FakeScan(), ctx, "/scan/acme", "/opt/reposcan")
    assert not isinstance(run, Failure)
    # one consolidated run, tagged with the scan's code-scanning category
    assert run.to_dict()["automationDetails"] == {"id": "reposcan/faux/"}
    assert ctx.commands[0][:2] == ["git", "ls-files"]  # the git-ignored-path lookup
    assert ctx.commands[1][0] == "/opt/reposcan/bin/trufflehog"


def test_run_scan_reports_a_nonzero_tool_exit_as_a_failure() -> None:
    ctx = _FakeContext(ExecResult(2, "", "trufflehog: bad target"))
    result = run_scan(_FakeScan(), ctx, "/scan/acme", "/opt/reposcan")
    assert isinstance(result, Failure)
    assert "trufflehog failed" in result.reason


def test_run_scan_streams_tool_progress_but_not_its_stdout() -> None:
    ctx = _FakeContext(ExecResult(0, "", ""))
    run_scan(_FakeScan(), ctx, "/scan/acme", "/opt/reposcan", stream=True)
    # The git ls-files lookup streams nothing; the tool's stderr (progress) streams
    # while its stdout (results) is captured but not echoed.
    assert ctx.streamed == [(False, False), (False, True)]


def test_run_scan_cwd_and_exclusions_per_invocation() -> None:
    # A filesystem tool triggers a git ls-files; git runs at the target, tools run at
    # their cwd (the target); an invocation may pin its cwd.
    ctx = _FakeContext(ExecResult(0, ".venv/\0secret.env\0", ""))
    scan = _Scan(
        [
            ToolInvocation("trivy", ["fs", "/scan/acme"]),
            ToolInvocation("govulncheck", ["-version"], cwd="/module"),
        ]
    )
    run_scan(scan, ctx, "/scan/acme", "/opt/reposcan")
    assert ctx.commands[0][:2] == ["git", "ls-files"]
    assert ctx.cwds == ["/scan/acme", "/scan/acme", "/module"]
    assert ctx.commands[1][3:] == ["--skip-dirs", ".venv", "--skip-files", "secret.env"]


def test_run_scan_records_tool_invocations_as_provenance() -> None:
    # The consolidated report carries each executed command; env is only what the
    # invocation set (never the inherited process environment).
    ctx = _FakeContext(ExecResult(0, "", ""))
    scan = _Scan([ToolInvocation("trufflehog", ["--version"], env={"K": "V"})])
    run = run_scan(scan, ctx, "/scan/acme", "/opt/reposcan")
    assert not isinstance(run, Failure)
    (invocation,) = run.to_dict()["invocations"]
    assert invocation["commandLine"] == "/opt/reposcan/bin/trufflehog --version"
    assert invocation["environmentVariables"] == {"K": "V"}
    assert invocation["exitCode"] == 0 and invocation["executionSuccessful"] is True
    assert invocation["properties"]["reposcan:tool"] == "trufflehog"


def test_run_scan_reads_output_file_and_passes_env() -> None:
    # An output_file makes run_scan use the file's content (read via cat), and the
    # invocation's env reaches the tool.
    ctx = _FakeContext(ExecResult(0, "FILE-BOM", ""))
    inv = ToolInvocation(
        "checkov", ["-d", "x"], env={"K": "V"}, output_file="/out.json"
    )
    scan = _Scan([inv])
    run_scan(scan, ctx, "/scan/acme", "/opt/reposcan")
    assert scan.seen[0].stdout == "FILE-BOM"
    assert {"K": "V"} in ctx.envs and ["cat", "/out.json"] in ctx.commands


def test_an_optional_tool_that_never_ran_is_still_recorded() -> None:
    # A tool whose process never starts produces no output, so its invocation is the
    # only trace it was meant to run at all. Without one, a scan that skipped a tool
    # looks exactly like one where the tool ran and found nothing -- which a reader
    # would take as "nothing is wrong" rather than "nothing looked".
    ctx = _FakeContext(Failure(reason="exec failed"))
    scan = _Scan([ToolInvocation("trufflehog", ["--version"], optional=True)])
    run = run_scan(scan, ctx, "/scan/acme", "/opt/reposcan")
    assert not isinstance(run, Failure)  # optional, so the scan itself survives
    (recorded,) = run.tool_invocations
    assert recorded.tool == "trufflehog"
    assert recorded.successful is False
    assert scan_status(run) is ScanStatus.PARTIAL


def test_a_scan_whose_tools_all_succeeded_is_complete() -> None:
    ctx = _FakeContext(ExecResult(0, "", ""))
    scan = _Scan([ToolInvocation("trufflehog", ["--version"])])
    run = run_scan(scan, ctx, "/scan/acme", "/opt/reposcan")
    assert not isinstance(run, Failure)
    assert scan_status(run) is ScanStatus.COMPLETE


class _NoOutputFileContext(_FakeContext):
    # The tool exits 0, but reading its output file back fails.
    def run(self, command: Sequence[str], **kwargs: object) -> ExecResult | Failure:
        if command[0] == "cat":
            return ExecResult(1, "", "cat: /out.json: No such file or directory")
        return super().run(command)


def test_an_optional_tool_that_wrote_no_output_file_makes_the_scan_partial() -> None:
    # The tool's exit code was fine, but it left nothing to read, so the scan holds
    # nothing from it and must not report itself as complete.
    ctx = _NoOutputFileContext(ExecResult(0, "", ""))
    inv = ToolInvocation("checkov", ["-d", "x"], output_file="/out.json", optional=True)
    run = run_scan(_Scan([inv]), ctx, "/scan/acme", "/opt/reposcan")
    assert not isinstance(run, Failure)
    (recorded,) = run.tool_invocations
    assert recorded.exit_code == 0
    assert recorded.successful is False
    assert scan_status(run) is ScanStatus.PARTIAL


class _UnparseableScan(SecurityScan):
    # An optional tool that exits 0 but whose output create_run cannot parse.
    name = "faux"

    def invocations(self, ctx: ExecutionContext, target: str) -> list[ToolInvocation]:
        return [ToolInvocation("trufflehog", ["--version"], optional=True)]

    def create_run(
        self, tool: str, output: ExecResult, target: str
    ) -> sarif.SarifRun | Failure:
        return Failure(reason="not SARIF")


def test_an_optional_tool_with_unparseable_output_makes_the_scan_partial() -> None:
    ctx = _FakeContext(ExecResult(0, "garbage", ""))
    run = run_scan(_UnparseableScan(), ctx, "/scan/acme", "/opt/reposcan")
    assert not isinstance(run, Failure)
    (recorded,) = run.tool_invocations
    assert recorded.successful is False
    assert scan_status(run) is ScanStatus.PARTIAL


class _Sbom(SbomScan):
    def __init__(self, invocations: list[ToolInvocation]) -> None:
        super().__init__()
        self._invocations = invocations

    def invocations(self, ctx: ExecutionContext, target: str) -> list[ToolInvocation]:
        return self._invocations


def test_an_optional_sbom_tool_without_cyclonedx_makes_the_sbom_partial() -> None:
    ctx = _FakeContext(ExecResult(0, "not json", ""))
    sbom = _Sbom([ToolInvocation("cdxgen", [], optional=True)])
    original = run_module.resolve_dependencies
    run_module.resolve_dependencies = lambda ctx, target, *args, **kwargs: target
    try:
        document = run_sbom_scan(sbom, ctx, "/scan/acme", "/opt/reposcan")
    finally:
        run_module.resolve_dependencies = original
    assert not isinstance(document, Failure)
    (recorded,) = document.tool_invocations
    assert recorded.successful is False
    assert scan_status(document) is ScanStatus.PARTIAL
