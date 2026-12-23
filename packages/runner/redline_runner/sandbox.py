"""Local sandbox runner and the shared runner factory.

The local runner executes pytest in a child process. It gives the child a
minimal environment, a wall-clock timeout, capped output, and, on Linux,
resource limits. The Docker runner implements the same ``SandboxRunner``
interface in ``docker.py``.
"""

from __future__ import annotations

import math
import os
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Protocol, runtime_checkable

from .models import CommandResult, ResourceLimits, SandboxPolicy
from .scrub import sandbox_environment, scrub_text


class SandboxError(RuntimeError):
    """Raised when the sandbox cannot start or has an invalid configuration."""


@runtime_checkable
class SandboxRunner(Protocol):
    """Interface shared by the local runner and the Docker runner."""

    mode: str

    def run_python(self, cwd: Path, args: Sequence[str]) -> CommandResult:
        """Run ``python <args>`` inside ``cwd`` and return a scrubbed result."""
        ...


def _read_limited(handle: object, cap: int) -> tuple[bytes, bool]:
    handle.flush()  # type: ignore[attr-defined]
    handle.seek(0)  # type: ignore[attr-defined]
    data: bytes = handle.read(cap + 1)  # type: ignore[attr-defined]
    if len(data) > cap:
        return data[:cap], True
    return data, False


def _decode(data: bytes, cap: int, truncated: bool) -> str:
    text = scrub_text(data.decode("utf-8", errors="replace"))
    if truncated:
        text += f"\n[REDLINE: output truncated at {cap} bytes]"
    return text


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass

    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def _linux_preexec(limits: ResourceLimits):
    """Return a pre-exec hook with resource limits on Linux, else ``None``."""
    if not sys.platform.startswith("linux"):
        return None

    def apply_limits() -> None:
        import resource

        # RLIMIT_AS counts reserved virtual memory, not RSS. Python and its
        # shared libraries reserve more than they use, so local mode allows a
        # 4x virtual ceiling. Docker mode will enforce a direct memory cap.
        address_space = limits.memory_mb * 4 * 1024 * 1024
        cpu_seconds = max(1, math.ceil(limits.wall_timeout_s))
        resource.setrlimit(
            resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1)
        )
        resource.setrlimit(resource.RLIMIT_AS, (address_space, address_space))
        resource.setrlimit(
            resource.RLIMIT_NPROC, (limits.pids_limit, limits.pids_limit)
        )
        resource.setrlimit(
            resource.RLIMIT_NOFILE, (limits.nofile_limit, limits.nofile_limit)
        )
        resource.setrlimit(
            resource.RLIMIT_FSIZE,
            (limits.max_file_bytes, limits.max_file_bytes),
        )
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    return apply_limits


class LocalSubprocessRunner:
    """Run Python test commands as a capped child process."""

    mode = "local"

    def __init__(self, policy: SandboxPolicy | None = None) -> None:
        self.policy = policy or SandboxPolicy()
        self.limits = self.policy.limits

    def run_python(self, cwd: Path, args: Sequence[str]) -> CommandResult:
        cwd_path = Path(cwd).resolve()
        if not cwd_path.is_dir():
            raise SandboxError(f"Sandbox working directory does not exist: {cwd_path}")

        limits = self.limits
        argv = [sys.executable, *[str(arg) for arg in args]]
        env = sandbox_environment()
        display_argv = tuple(argv)

        popen_kwargs: dict[str, object] = {}
        if os.name == "nt":
            popen_kwargs["creationflags"] = int(
                getattr(subprocess, "CREATE_NO_WINDOW", 0)
            ) | int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        else:
            popen_kwargs["start_new_session"] = True
            preexec = _linux_preexec(limits)
            if preexec is not None:
                popen_kwargs["preexec_fn"] = preexec

        start = time.perf_counter()
        timed_out = False
        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            try:
                proc = subprocess.Popen(
                    argv,
                    cwd=str(cwd_path),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout_file,
                    stderr=stderr_file,
                    **popen_kwargs,
                )
            except OSError as exc:
                raise SandboxError(f"Could not start sandbox process: {exc}") from exc

            try:
                proc.wait(timeout=limits.wall_timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_process_tree(proc)

            duration_ms = int((time.perf_counter() - start) * 1000)
            raw_stdout, stdout_truncated = _read_limited(
                stdout_file, limits.max_output_bytes
            )
            raw_stderr, stderr_truncated = _read_limited(
                stderr_file, limits.max_output_bytes
            )

        return CommandResult(
            mode=self.mode,
            argv=display_argv,
            exit_code=proc.returncode,
            stdout=_decode(raw_stdout, limits.max_output_bytes, stdout_truncated),
            stderr=_decode(raw_stderr, limits.max_output_bytes, stderr_truncated),
            timed_out=timed_out,
            duration_ms=duration_ms,
            output_truncated=stdout_truncated or stderr_truncated,
        )


def create_runner(
    mode: str = "local",
    policy: SandboxPolicy | None = None,
) -> SandboxRunner:
    """Create a runner by name.

    ``local`` runs a capped subprocess on the host. ``docker`` runs each test
    in a fresh network-disabled container and needs Docker plus the sandbox
    image (``redline-sandbox:local`` by default).
    """
    normalized = mode.strip().lower()
    if normalized == "local":
        return LocalSubprocessRunner(policy)
    if normalized == "docker":
        from .docker import DockerCliRunner

        return DockerCliRunner(policy)
    raise ValueError(f"Unknown runner mode: {mode!r}")
