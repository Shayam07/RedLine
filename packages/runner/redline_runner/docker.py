"""Optional Docker sandbox runner.

Each test command runs in a fresh container with no network, a read-only root
filesystem, a non-root user, dropped Linux capabilities, and hard CPU, memory,
PID, and file-descriptor limits. Only the temporary target copy is mounted.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from uuid import uuid4

from .models import CommandResult, SandboxPolicy
from .sandbox import (
    SandboxError,
    _decode,
    _kill_process_tree,
    _read_limited,
)

# Only non-secret host values needed by the Docker CLI are passed to it.
# The sandboxed target gets its environment from explicit --env flags instead.
_DOCKER_CLI_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "HOME",
        "USERPROFILE",
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_CONFIG",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "TEMP",
        "TMP",
        "LOCALAPPDATA",
        "APPDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMDATA",
    }
)

_SANDBOX_ENV = (
    "HOME=/tmp",
    "LANG=C.UTF-8",
    "PYTHONDONTWRITEBYTECODE=1",
    "PYTHONHASHSEED=0",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1",
    "PYTHONUNBUFFERED=1",
    "REDLINE_SANDBOX=1",
    "TMPDIR=/tmp",
)


def docker_cli_environment() -> dict[str, str]:
    """Return the small host environment the Docker CLI needs."""
    return {
        key: value
        for key, value in os.environ.items()
        if key.upper() in _DOCKER_CLI_ENV_ALLOWLIST
    }


def _make_workspace_writable(work: Path) -> None:
    """Let the non-root sandbox user write in a throwaway workspace copy.

    The verifier gives the runner a temporary copy, never the original target.
    On a Linux host the copy is owned by the API user, so the container user
    (uid 10001 by default) needs group/other write access to edit and test it.
    """
    write_bits = stat.S_IWGRP | stat.S_IWOTH
    execute_bits = stat.S_IXGRP | stat.S_IXOTH
    for root, dirs, files in os.walk(work):
        root_path = Path(root)
        try:
            os.chmod(root_path, root_path.stat().st_mode | write_bits | execute_bits)
        except OSError:
            pass
        for name in dirs:
            path = root_path / name
            try:
                os.chmod(path, path.stat().st_mode | write_bits | execute_bits)
            except OSError:
                pass
        for name in files:
            path = root_path / name
            try:
                os.chmod(path, path.stat().st_mode | write_bits)
            except OSError:
                pass


class DockerCliRunner:
    """Run Python test commands in ephemeral, network-disabled containers."""

    mode = "docker"

    def __init__(
        self,
        policy: SandboxPolicy | None = None,
        *,
        docker_bin: str = "docker",
    ) -> None:
        self.policy = policy or SandboxPolicy()
        self.limits = self.policy.limits
        self._docker_bin = docker_bin

    def build_command(
        self,
        cwd: Path,
        args: Sequence[str],
        container_name: str,
    ) -> list[str]:
        """Build the complete ``docker run`` command for one sandboxed test."""
        limits = self.limits
        policy = self.policy
        work = Path(cwd).resolve()
        command = [
            self._docker_bin,
            "run",
            "--rm",
            "--name",
            container_name,
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            policy.run_as_user,
            "--pids-limit",
            str(limits.pids_limit),
            "--memory",
            f"{limits.memory_mb}m",
            "--memory-swap",
            f"{limits.memory_mb}m",
            "--cpus",
            f"{limits.cpu_cores:g}",
            "--ulimit",
            f"nofile={limits.nofile_limit}:{limits.nofile_limit}",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,size=64m,mode=1777",
            "--mount",
            f"type=bind,source={work},target=/workspace",
            "--workdir",
            "/workspace",
        ]
        for entry in _SANDBOX_ENV:
            command.extend(["--env", entry])
        command.append(policy.image)
        command.append("python")
        command.extend(str(arg) for arg in args)
        return command

    @staticmethod
    def _remove_container(
        docker_bin: str,
        env: dict[str, str],
        container_name: str,
    ) -> None:
        try:
            subprocess.run(
                [docker_bin, "rm", "-f", container_name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
                env=env,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass

    def run_python(self, cwd: Path, args: Sequence[str]) -> CommandResult:
        cwd_path = Path(cwd).resolve()
        if not cwd_path.is_dir():
            raise SandboxError(f"Sandbox working directory does not exist: {cwd_path}")

        docker_bin = shutil.which(self._docker_bin)
        if docker_bin is None:
            raise SandboxError(
                "Docker CLI is not installed or not on PATH. "
                "Install Docker or use REDLINE_RUNNER=local."
            )

        limits = self.limits
        _make_workspace_writable(cwd_path)
        env = docker_cli_environment()
        container_name = f"redline-sandbox-{uuid4().hex[:12]}"
        argv = self.build_command(cwd_path, args, container_name)
        # Use the resolved executable path while keeping the same arguments.
        argv[0] = docker_bin

        popen_kwargs: dict[str, object] = {}
        if os.name == "nt":
            popen_kwargs["creationflags"] = int(
                getattr(subprocess, "CREATE_NO_WINDOW", 0)
            ) | int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        else:
            popen_kwargs["start_new_session"] = True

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
                raise SandboxError(f"Could not start Docker sandbox: {exc}") from exc

            try:
                proc.wait(timeout=limits.wall_timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_process_tree(proc)
                self._remove_container(docker_bin, env, container_name)

            duration_ms = int((time.perf_counter() - start) * 1000)
            raw_stdout, stdout_truncated = _read_limited(
                stdout_file, limits.max_output_bytes
            )
            raw_stderr, stderr_truncated = _read_limited(
                stderr_file, limits.max_output_bytes
            )

        return CommandResult(
            mode=self.mode,
            argv=tuple(argv),
            exit_code=proc.returncode,
            stdout=_decode(raw_stdout, limits.max_output_bytes, stdout_truncated),
            stderr=_decode(raw_stderr, limits.max_output_bytes, stderr_truncated),
            timed_out=timed_out,
            duration_ms=duration_ms,
            output_truncated=stdout_truncated or stderr_truncated,
        )
