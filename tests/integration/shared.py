# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Shared utils for the docker and lxd integration tests."""

import io
import logging
import os
import tempfile
from collections.abc import Iterator
from contextlib import (
    contextmanager,
    nullcontext,
    redirect_stderr,
    redirect_stdout,
)

from reposcan.actions.exec import execute
from reposcan.backends import ContainerBackend
from reposcan.execution.context import ExecutionContext
from reposcan.execution.process import ExecResult, Failure
from reposcan.image.build_spec import build_spec
from reposcan.image.builder import ensure_image
from reposcan.tools.install import current_platform
from reposcan.tools.registry import TOOLS

logger = logging.getLogger(__name__)


# The command that makes each tool print its version. The expected result is the tool's
# pinned version from the registry, so the fixture can't drift from what is installed.
_VERSION_PROBE = {
    "semgrep": ["--version"],
    "checkov": ["--version"],
    "zizmor": ["--version"],
    "trufflehog": ["--version"],
    "syft": ["--version"],
    "grype": ["--version"],
    "trivy": ["--version"],
    "poutine": ["version"],
    "cdxgen": ["--version"],
    "govulncheck": ["-version"],
}


def exercise_lifecycle(ctx: ExecutionContext) -> None:
    """Test execution context lifecycle.

    Run a series of commands in an already-started context and check that:
     - they execute inside an ubuntu:26.04 container
     - cwd, env, and exit-code are honored.
    """
    # Runs in the ubuntu:26.04 image, not on the host.
    os_release = ctx.run(["cat", "/etc/os-release"])
    assert isinstance(os_release, ExecResult), os_release
    assert os_release.ok
    assert 'VERSION_ID="26.04"' in os_release.stdout

    # The command's exit code is propagated.
    exit_code = ctx.run(["sh", "-c", "exit 7"])
    assert isinstance(exit_code, ExecResult), exit_code
    assert exit_code.exit_code == 7

    # Per-command env reaches the container.
    env = ctx.run(["sh", "-c", "echo $REPOSCAN_IT"], env={"REPOSCAN_IT": "present"})
    assert isinstance(env, ExecResult), env
    assert env.stdout.strip() == "present"

    # cwd is honored.
    cwd = ctx.run(["pwd"], cwd="/tmp")
    assert isinstance(cwd, ExecResult), cwd
    assert cwd.stdout.strip() == "/tmp"


@contextmanager
def _isolated_cache() -> Iterator[None]:
    """Keep the image-identity cache out of the developer's ~/.local/share."""
    saved = os.environ.get("XDG_DATA_HOME")
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["XDG_DATA_HOME"] = tmp
        try:
            yield
        finally:
            if saved is None:
                os.environ.pop("XDG_DATA_HOME", None)
            else:
                os.environ["XDG_DATA_HOME"] = saved


def _invoke(ctx: ExecutionContext, name: str, args: list[str]) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = execute(ctx, [name, *args], timeout=180)
    return code, out.getvalue() + err.getvalue()


def probe_every_tool_in(
    backend: ContainerBackend, *, force_rebuild: bool = False
) -> None:
    """Ensure the tool image exists in `backend` and invoke every tool in it.

    Reuse an image that still verifies unless `force_rebuild` is set. Then run every
    tool through the real, unpatched `exec` with a version probe and check that the
    pinned version appears in its output.

    The first build downloads and installs every tool and can take several minutes.
    """
    availability = backend.availability()
    assert availability.ok, f"{backend.name} unavailable: {availability.reason}"
    assert set(_VERSION_PROBE) == set(TOOLS)  # probe table matches the tool set

    builder = backend.image_builder()
    with _isolated_cache() if force_rebuild else nullcontext():
        action = "reusing" if force_rebuild else "building"
        logger.info("[%s] %s tool image; output follows", backend.name, action)
        reference = ensure_image(
            builder, build_spec(current_platform()), force=force_rebuild
        )
        assert not isinstance(reference, Failure), reference
        logger.info("[%s] starting container from %s", backend.name, reference)
        ctx = backend.context(reference)
        started = ctx.start()
        assert started is None, f"{backend.name} container failed to start: {started}"
        try:
            for name, args in _VERSION_PROBE.items():
                logger.info("[%s] invoke %s %s", backend.name, name, " ".join(args))
                code, output = _invoke(ctx, name, args)
                assert code == 0, f"{name} exited {code}: {output}"
                assert TOOLS[name].version in output, f"{name}: {output!r}"
                logger.info("[%s] %s -> %s OK", backend.name, name, TOOLS[name].version)
        finally:
            ctx.stop()
