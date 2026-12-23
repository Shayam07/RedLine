"""Policy and result models for sandbox execution."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ResourceLimits:
    """Hard bounds applied to every sandboxed test command."""

    wall_timeout_s: float = 30.0
    cpu_cores: float = 0.5
    memory_mb: int = 256
    pids_limit: int = 64
    nofile_limit: int = 256
    max_file_bytes: int = 8 * 1024 * 1024
    max_output_bytes: int = 64 * 1024

    def __post_init__(self) -> None:
        if not 0 < self.wall_timeout_s <= 300:
            raise ValueError("wall_timeout_s must be greater than 0 and at most 300")
        if not 0 < self.cpu_cores <= 8:
            raise ValueError("cpu_cores must be greater than 0 and at most 8")
        if not 64 <= self.memory_mb <= 4096:
            raise ValueError("memory_mb must be between 64 and 4096")
        if not 1 <= self.pids_limit <= 1024:
            raise ValueError("pids_limit must be between 1 and 1024")
        if not 16 <= self.nofile_limit <= 4096:
            raise ValueError("nofile_limit must be between 16 and 4096")
        if self.max_file_bytes < 1024:
            raise ValueError("max_file_bytes must be at least 1024")
        if self.max_output_bytes < 256:
            raise ValueError("max_output_bytes must be at least 256")


@dataclass(frozen=True)
class SandboxPolicy:
    """Execution policy shared by all runners.

    ``image`` and ``run_as_user`` are reserved for the Docker runner, which is
    added in a later phase. The local runner uses the resource limits only.
    """

    image: str = "redline-sandbox:local"
    run_as_user: str = "10001:10001"
    limits: ResourceLimits = field(default_factory=ResourceLimits)


@dataclass(frozen=True)
class CommandResult:
    """Result of one sandboxed command. Output is already scrubbed and capped."""

    mode: str
    argv: tuple[str, ...]
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_ms: int
    output_truncated: bool
