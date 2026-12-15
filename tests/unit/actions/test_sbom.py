# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Tests for the sbom command."""

import io
import json
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

import pytest

import reposcan.actions.sbom as sbom_cmd
from reposcan import reposcan_version
from reposcan.execution.process import Failure
from reposcan.scans.sbom import SbomScan
from tests.unit.actions.helpers import (
    FAKE_REPOSITORY,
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


def test_offline_sbom_warns_and_passes_option(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    captured: list[SbomScan] = []
    action = sbom_cmd.SbomCommand(path=str(tmp_path), trivy_offline=True)
    with patch_run_sbom_scan(sbom_cmd, sbom_artifact(0), captured=captured):
        assert action.run() == 0
    assert captured[0].trivy_offline
    assert "the SBOM may be incomplete" in caplog.text


@pytest.mark.parametrize(
    "reason",
    [
        "trivy failed: Maven repository returned HTTP 429 Too Many Requests",
        "trivy failed: the repository blocks all subsequent requests from this "
        "IP until the block clears. Populate the local Maven cache first.",
    ],
)
def test_maven_rate_limit_reports_opt_in_workaround(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, reason: str
) -> None:
    action = sbom_cmd.SbomCommand(path=str(tmp_path))
    error = Failure(reason=reason)
    with patch_run_sbom_scan(sbom_cmd, error):
        assert action.run() == 1
    assert error.reason in caplog.text
    assert "--trivy-offline" in caplog.text


def test_other_failures_do_not_suggest_trivy_offline(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    action = sbom_cmd.SbomCommand(path=str(tmp_path))
    with patch_run_sbom_scan(sbom_cmd, Failure(reason="syft failed: HTTP 429")):
        assert action.run() == 1
    assert "--trivy-offline" not in caplog.text
