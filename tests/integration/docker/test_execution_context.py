# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Integration tests using the docker execution context."""

import logging
import tempfile
from pathlib import Path

from reposcan.backends import DockerBackend
from reposcan.execution.context import mounted_target
from reposcan.execution.process import ExecResult, Failure
from tests.integration.shared import exercise_lifecycle

logger = logging.getLogger(__name__)


def test_docker_context_lifecycle() -> None:
    backend = DockerBackend()
    availability = backend.availability()
    assert availability.ok, f"docker unavailable: {availability.reason}"

    logger.info("[docker] starting ubuntu:26.04 container")
    ctx = backend.context()
    started = ctx.start()
    assert started is None, f"docker run failed: {started}"
    try:
        exercise_lifecycle(ctx)
    finally:
        ctx.stop()

    # After stop the context has no running container.
    assert isinstance(ctx.run(["true"]), Failure)


def test_docker_context_mounts_a_source_read_only() -> None:
    backend = DockerBackend()
    availability = backend.availability()
    assert availability.ok, f"docker unavailable: {availability.reason}"

    with tempfile.TemporaryDirectory() as source:
        Path(source, "marker.txt").write_text("hello")
        target = mounted_target(source)
        logger.info("[docker] mounting %s at %s", source, target)
        ctx = backend.context(mount_source=source)
        assert ctx.start() is None
        try:
            # The mounted file is visible inside the container at the kept-name path.
            seen = ctx.run(["cat", f"{target}/marker.txt"])
            assert isinstance(seen, ExecResult) and seen.ok, seen
            assert seen.stdout.strip() == "hello"
            # The mount is read-only: writing into it fails.
            write = ctx.run(["sh", "-c", f"echo x > {target}/new.txt"])
            assert isinstance(write, ExecResult) and not write.ok, write
        finally:
            ctx.stop()
