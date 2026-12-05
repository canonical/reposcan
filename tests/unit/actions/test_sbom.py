# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Tests for the sbom command."""

import io
import json
import tempfile
from contextlib import redirect_stdout

import reposcan.actions.sbom as sbom_cmd
from reposcan import reposcan_version
from reposcan.execution.process import Failure
from reposcan.scans.model import ToolInvocationRecord
from reposcan.scans.sbom import SbomScan
from tests.unit.actions.helpers import (
    FAKE_REPOSITORY,
    capture_logs,
    patch_run_sbom_scan,
    sbom_artifact,
)


def test_sbom_exits_zero_and_prints_a_component_table() -> None:
    out = io.StringIO()
    with tempfile.TemporaryDirectory() as repo:
        action = sbom_cmd.SbomCommand(path=repo)
        with patch_run_sbom_scan(sbom_cmd, sbom_artifact(3)), redirect_stdout(out):
            code = action.run()
    assert code == 0  # an SBOM is an inventory, never pass/fail
    assert "COMPONENT" in out.getvalue() and "c0" in out.getvalue()


def test_sbom_forwards_dependency_options_to_the_scan() -> None:
    captured: list[SbomScan] = []
    with tempfile.TemporaryDirectory() as repo:
        action = sbom_cmd.SbomCommand(
            path=repo, include_dev_dependencies=True, allow_code_execution=True
        )
        with (
            patch_run_sbom_scan(sbom_cmd, sbom_artifact(0), captured=captured),
            redirect_stdout(io.StringIO()),
        ):
            action.run()
    (scan,) = captured
    assert scan.include_dev_dependencies and scan.allow_code_execution


def test_sbom_reports_a_scan_failure_as_one() -> None:
    with tempfile.TemporaryDirectory() as repo:
        action = sbom_cmd.SbomCommand(path=repo)
        with patch_run_sbom_scan(sbom_cmd, Failure(reason="cdxgen crashed")):
            code = action.run()
    assert code == 1


def test_the_sbom_carries_analysis_metadata() -> None:
    out = io.StringIO()
    with tempfile.TemporaryDirectory() as repo:
        action = sbom_cmd.SbomCommand(path=repo, format="json")
        with patch_run_sbom_scan(sbom_cmd, sbom_artifact(2)), redirect_stdout(out):
            action.run()
    metadata = json.loads(out.getvalue())["metadata"]
    assert metadata["tools"] == [{"name": "reposcan", "version": reposcan_version()}]
    assert metadata["timestamp"]
    properties = {p["name"]: json.loads(p["value"]) for p in metadata["properties"]}
    assert properties["reposcan:analysis"]["uuid"]
    # CycloneDX has no version-control field, so the repository is all in properties.
    repository = properties["reposcan:repository"]
    assert repository["origin"] == FAKE_REPOSITORY.identity.origin
    assert repository["commitSha"] == FAKE_REPOSITORY.commit_sha


def test_a_partial_sbom_is_not_reported_as_complete() -> None:
    artifact = sbom_artifact(2)
    artifact.record_invocations(
        [
            ToolInvocationRecord("trivy", [], exit_code=0, successful=True),
            ToolInvocationRecord("cdxgen", [], exit_code=1, successful=False),
        ]
    )
    with tempfile.TemporaryDirectory() as repo:
        action = sbom_cmd.SbomCommand(path=repo)
        with (
            patch_run_sbom_scan(sbom_cmd, artifact),
            redirect_stdout(io.StringIO()),
            capture_logs() as messages,
        ):
            code = action.run()
    assert code == 0  # still an inventory, not a pass/fail verdict
    assert not any("sbom complete" in message for message in messages)
    assert "sbom partial: 2 component(s); no usable output from cdxgen" in messages
