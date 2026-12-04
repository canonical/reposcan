# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""SARIF tests.scans.sarif)."""

import hashlib
import json
from dataclasses import asdict
from typing import cast

from reposcan.execution.context import ExecutionContext
from reposcan.execution.process import ExecResult
from reposcan.scans import sarif
from reposcan.scans.model import ToolInvocationRecord
from reposcan.scans.repo import ProjectIdentity, RepositoryState


def test_build_creates_a_finding_normalized_at_construction() -> None:
    finding = sarif.SarifResult.build(
        "AWS",
        "leaked key",
        "/scan/repo/src/app.py",
        12,
        "trufflehog",
        "/scan/repo",
        level="error",
    )
    assert finding.rule_id == "AWS"
    assert finding.message == "leaked key"
    assert finding.uri == "src/app.py"  # relativized at creation
    assert finding.line == 12
    assert finding.location == "src/app.py:12"
    assert finding.level == "error"
    assert finding.scanners == ["trufflehog"]  # annotated at creation
    assert finding.key == ("AWS", "src/app.py", 12)


def test_from_runs_wraps_a_run_built_from_results() -> None:
    finding = sarif.SarifResult.build(
        "AWS", "k", "/scan/repo/src/app.py", 3, "trufflehog", "/scan/repo"
    )
    run = sarif.SarifRun.from_results("trufflehog", "1.0", [finding])
    doc = sarif.SarifDocument.from_runs([run])
    (assembled,) = doc.results()
    assert assembled.uri == "src/app.py"  # already relative from build
    assert assembled.scanners == ["trufflehog"]
    assert doc.to_dict()["runs"][0]["tool"]["driver"]["name"] == "trufflehog"


def test_parse_normalizes_each_result_at_ingestion() -> None:
    text = json.dumps(
        {
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "rules": [
                                {"id": "R", "defaultConfiguration": {"level": "error"}}
                            ]
                        }
                    },
                    "results": [
                        {
                            "ruleId": "R",
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {
                                            "uri": "file:///scan/repo/x.py"
                                        },
                                        "region": {"startLine": 4},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    doc = sarif.parse(text, "semgrep", "/scan/repo")
    assert doc is not None
    (finding,) = doc.results()
    assert finding.uri == "x.py"  # file:// scheme and target prefix stripped
    assert finding.scanners == ["semgrep"]  # scanner annotated on ingest
    assert finding.level == "error"  # inherited from the rule's configuration


def test_parse_relativizes_every_location_not_just_the_primary() -> None:
    def _loc(uri: str) -> dict:
        return {"physicalLocation": {"artifactLocation": {"uri": uri}}}

    text = json.dumps(
        {
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "R",
                            "level": "warning",
                            "locations": [
                                _loc("/scan/repo/a.py"),
                                _loc("/scan/repo/nested/b.py"),
                            ],
                        }
                    ]
                }
            ]
        }
    )
    doc = sarif.parse(text, "semgrep", "/scan/repo")
    assert doc is not None
    (result,) = doc.results()
    uris = [
        location["physicalLocation"]["artifactLocation"]["uri"]
        for location in result.result["locations"]  # raw dict: all locations, not [0]
    ]
    assert uris == ["a.py", "nested/b.py"]  # both locations relativized, not just [0]


def test_add_primarylocationlinehash() -> None:
    class _Ctx:
        def run(self, command: list[str], **kwargs: object) -> ExecResult:
            return ExecResult(0, "import os\nSECRET = 'abc'\n", "")

    region = {"startLine": 2, "snippet": {"text": "    other = 'text'"}}
    physical = {"artifactLocation": {"uri": "x.py"}, "region": region}
    result = {
        "ruleId": "R",
        "level": "warning",
        "locations": [{"physicalLocation": physical}],
    }
    doc = sarif.parse(json.dumps({"runs": [{"results": [result]}]}), "semgrep", "/r")
    assert doc is not None
    (run,) = doc.runs()
    sarif.add_primarylocationlinehash(run, cast(ExecutionContext, _Ctx()), "/r")
    (finding,) = run.results()
    digest = hashlib.sha256(b"SECRET = 'abc'").hexdigest()[:16]
    # The first occurrence of that line's content in that file.
    expected = f"{digest}:1"
    assert finding.result["partialFingerprints"]["primaryLocationLineHash"] == expected


def test_identical_lines_in_one_file_get_distinct_fingerprints() -> None:
    class _Ctx:
        def run(self, command: list[str], **kwargs: object) -> ExecResult:
            return ExecResult(0, "password = get()\npassword = get()\n", "")

    findings = [
        sarif.SarifResult.build("R", "hardcoded", "conf.py", line, "semgrep", "/r")
        for line in (1, 2)
    ]
    run = sarif.SarifRun.from_results("semgrep", "1.0", findings)
    sarif.add_primarylocationlinehash(run, cast(ExecutionContext, _Ctx()), "/r")
    hashes = [
        stored.result["partialFingerprints"]["primaryLocationLineHash"]
        for stored in run.results()
    ]
    digest = hashlib.sha256(b"password = get()").hexdigest()[:16]
    # Same content, so the same hash; the occurrence index is what tells them apart.
    assert hashes == [f"{digest}:1", f"{digest}:2"]


def test_add_primarylocationlinehash_skips_when_the_source_is_unreadable() -> None:
    class _Ctx:
        def run(self, command: list[str], **kwargs: object) -> ExecResult:
            return ExecResult(1, "", "")

    finding = sarif.SarifResult.build("AWS", "k", "app.py", 12, "trufflehog", "/r")
    run = sarif.SarifRun.from_results("trufflehog", "1.0", [finding])
    sarif.add_primarylocationlinehash(run, cast(ExecutionContext, _Ctx()), "/r")
    (stored,) = run.results()
    assert "partialFingerprints" not in stored.result


def test_parse_returns_none_for_non_sarif_text() -> None:
    assert sarif.parse("not json", "semgrep", "/scan/repo") is None


def _suppression_doc(suppressions: object) -> str:
    return json.dumps(
        {
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "R",
                            "level": "error",
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "/r/app.py"},
                                        "region": {"startLine": 1},
                                    }
                                }
                            ],
                            "suppressions": suppressions,
                        }
                    ]
                }
            ]
        }
    )


def test_parse_drops_accepted_suppressions_and_records_the_count() -> None:
    doc = sarif.parse(_suppression_doc([{"kind": "inSource"}]), "semgrep", "/r")
    assert doc is not None
    (run,) = doc.runs()
    assert run.results() == []  # accepted (default status) suppression is ignored
    assert run.suppressed == 1


def test_parse_keeps_under_review_suppressions() -> None:
    doc = sarif.parse(
        _suppression_doc([{"kind": "inSource", "status": "underReview"}]),
        "semgrep",
        "/r",
    )
    assert doc is not None
    (run,) = doc.runs()
    assert len(run.results()) == 1  # not accepted, so kept
    assert run.suppressed == 0


def test_parse_drops_when_any_suppression_is_accepted() -> None:
    doc = sarif.parse(
        _suppression_doc(
            [
                {"kind": "inSource", "status": "underReview"},
                {"kind": "external"},  # accepted by default
            ]
        ),
        "semgrep",
        "/r",
    )
    assert doc is not None
    (run,) = doc.runs()
    assert run.results() == []
    assert run.suppressed == 1


def test_parse_keeps_findings_with_a_rejected_suppression() -> None:
    doc = sarif.parse(
        _suppression_doc(
            [{"kind": "inSource"}, {"kind": "external", "status": "rejected"}]
        ),
        "semgrep",
        "/r",
    )
    assert doc is not None
    (run,) = doc.runs()
    assert len(run.results()) == 1  # a rejected suppression overrules the accepted
    assert run.suppressed == 0


def _suppressed_run(line: int, scanner: str = "semgrep") -> sarif.SarifRun:
    doc = json.loads(_suppression_doc([{"kind": "inSource"}]))
    doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"] = {
        "startLine": line
    }
    run = sarif.parse_run(json.dumps(doc), scanner, "/r")
    assert run is not None
    return run


def test_merge_runs_counts_distinct_suppressed_findings() -> None:
    merged = sarif.merge_runs([_suppressed_run(1), _suppressed_run(2)])
    assert merged.suppressed == 2
    assert merged.to_dict()["properties"]["reposcan:suppressed"] == 2


def test_merge_runs_counts_a_finding_two_tools_suppress_once() -> None:
    merged = sarif.merge_runs(
        [_suppressed_run(1, "trivy"), _suppressed_run(1, "grype")]
    )
    assert merged.suppressed == 1


def test_merge_runs_does_not_count_a_finding_another_tool_reports() -> None:
    reported = sarif.SarifRun.from_results(
        "grype", "1", [sarif.SarifResult.build("R", "k", "/r/app.py", 1, "grype", "/r")]
    )
    merged = sarif.merge_runs([_suppressed_run(1, "trivy"), reported])
    assert len(merged.results()) == 1
    assert merged.suppressed == 0


def test_suppressed_keys_stay_out_of_the_rendered_run() -> None:
    run = _suppressed_run(1)
    assert run.suppressed == 1
    assert "_reposcanSuppressedKeys" not in json.dumps(run.to_dict())


def test_document_totals_suppressed_counts_after_a_round_trip() -> None:
    report = sarif.SarifDocument.from_runs([_suppressed_run(1), _suppressed_run(2)])
    reread = sarif.parse(json.dumps(report.to_dict()))
    assert reread is not None
    assert reread.suppressed() == 2  # read back from the reposcan:suppressed property


def test_merge_runs_dedups_unions_scanners_and_carries_invocations() -> None:
    # Two tool runs report the same finding (same rule and location) plus a unique one;
    # merge_runs dedups the shared finding, unions its scanner list, and carries both
    # runs' recorded tool invocations onto the one merged run.
    shared_a = sarif.SarifResult.build("AWS", "k", "/r/app.py", 1, "trivy", "/r")
    unique = sarif.SarifResult.build("GCP", "k", "/r/other.py", 2, "trivy", "/r")
    shared_b = sarif.SarifResult.build("AWS", "k", "/r/app.py", 1, "grype", "/r")
    first = sarif.SarifRun.from_results("trivy", "1.0", [shared_a, unique])
    second = sarif.SarifRun.from_results("grype", "1.0", [shared_b])
    first.record_invocations(
        [ToolInvocationRecord(tool="trivy", args=[], command=("trivy",))]
    )
    second.record_invocations(
        [ToolInvocationRecord(tool="grype", args=[], command=("grype",))]
    )

    merged = sarif.merge_runs([first, second])

    results = merged.results()
    assert len(results) == 2  # the shared finding is deduped
    (shared,) = [result for result in results if result.rule_id == "AWS"]
    assert sorted(shared.scanners) == ["grype", "trivy"]  # scanner lists unioned
    tools = [
        inv["properties"]["reposcan:tool"] for inv in merged.to_dict()["invocations"]
    ]
    assert tools == ["trivy", "grype"]  # each run's invocations carried


def test_from_runs_keeps_one_run_per_scan_without_cross_scan_dedup() -> None:
    # from_runs assembles several scans' consolidated runs into a multi-run report: each
    # scan stays its own run (driver, automationDetails, results) -- no dedup across
    # scans, even when two scans report the same rule and location.
    sast = sarif.SarifRun.from_results(
        "semgrep",
        "1.0",
        [sarif.SarifResult.build("R", "k", "/r/app.py", 1, "semgrep", "/r")],
    )
    sast.set_automation_id("reposcan/sast/")
    secrets = sarif.SarifRun.from_results(
        "trufflehog",
        "1.0",
        [sarif.SarifResult.build("R", "k", "/r/app.py", 1, "trufflehog", "/r")],
    )
    secrets.set_automation_id("reposcan/secrets/")

    report = sarif.SarifDocument.from_runs([sast, secrets])

    runs = report.to_dict()["runs"]
    assert [run["automationDetails"]["id"] for run in runs] == [
        "reposcan/sast/",
        "reposcan/secrets/",
    ]
    assert report.count() == 2  # both kept: no cross-scan dedup


def test_recorded_invocations_survive_a_json_round_trip_as_records() -> None:
    # Every field set, so the round trip is checked against the whole record rather
    # than against whichever fields happen not to be at their defaults.
    inv = ToolInvocationRecord(
        tool="govulncheck",
        args=["-format", "sarif", "./..."],
        ok_codes=(0, 3),
        cwd="/scan/x/sub",
        env={"GOFLAGS": "-mod=mod"},
        output_file="govulncheck.json",
        optional=True,
        version="1.1.4",
        command=("/opt/govulncheck", "-format", "sarif", "./...", "--exclude", "v"),
        working_directory="/scan/x/sub",
        environment={"GOFLAGS": "-mod=mod"},
        exit_code=3,
        successful=True,
    )
    run = sarif.SarifRun.from_results("govulncheck", "1.1.4", [])
    run.record_invocations([inv])
    rendered = run.to_dict()

    # Reading the document back gives records again, not opaque JSON, so a
    # read-modify-write keeps provenance the next writer can account for.
    reread = sarif.SarifRun(json.loads(json.dumps(rendered)))
    (restored,) = reread.tool_invocations
    # Field by field, so a mismatch names the field rather than the whole record.
    assert asdict(restored) == asdict(inv)
    assert reread.to_dict() == rendered  # and rendering again changes nothing


def test_invocations_another_producer_wrote_are_left_alone() -> None:
    theirs = {"commandLine": "other-tool --go", "exitCode": 0}
    run = sarif.SarifRun(
        {"tool": {"driver": {"name": "other"}}, "results": [], "invocations": [theirs]}
    )
    # Not reposcan's, so not read as a record and not reshaped into one.
    assert run.tool_invocations == []
    assert run.to_dict()["invocations"] == [theirs]


def test_a_repository_with_no_remote_gets_no_version_control_provenance() -> None:
    run = sarif.SarifRun.from_results("t", "1", [])
    run.record_provenance(
        RepositoryState(identity=ProjectIdentity("acme"), commit_sha="abc123"),
        analysis_uuid="u",
        started_at="2026-08-24T10:00:00Z",
        finished_at="2026-08-24T10:05:00Z",
        reposcan_version="0.2.0",
    )
    rendered = run.to_dict()
    # SARIF requires a repositoryUri, and a repository with no remote has none
    assert "versionControlProvenance" not in rendered
    # The commit is retained
    assert rendered["properties"]["reposcan:repository"]["commitSha"] == "abc123"
