# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Integration tests with the lxd execution context.

The LXD image may be downloaded on first run, so the first test can be slow.
"""

import logging

from reposcan.backends import LxdBackend
from reposcan.execution.process import Failure
from tests.integration.shared import exercise_lifecycle

logger = logging.getLogger(__name__)


def test_lxd_context_lifecycle() -> None:
    backend = LxdBackend()
    availability = backend.availability()
    assert availability.ok, f"lxd unavailable: {availability.reason}"

    logger.info("[lxd] launching ubuntu:26.04 container (may download the image)")
    ctx = backend.context()
    started = ctx.start()
    # If this fails right after launch, the container may not be ready to exec yet
    # and LxdContext.start would need a readiness wait.
    assert started is None, f"lxc launch failed: {started}"
    try:
        exercise_lifecycle(ctx)
    finally:
        ctx.stop()

    # After stop the context has no running container.
    assert isinstance(ctx.run(["true"]), Failure)
