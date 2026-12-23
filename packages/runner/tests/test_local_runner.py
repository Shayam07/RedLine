from dataclasses import replace
from pathlib import Path

import pytest

from redline_runner import (
    CommandResult,
    LocalSubprocessRunner,
    ResourceLimits,
    SandboxError,
    SandboxPolicy,
    SandboxRunner,
    create_runner,
    sandbox_environment,
)


def _runner(**limit_overrides) -> LocalSubprocessRunner:
    limits = replace(ResourceLimits(), **limit_overrides)
    return LocalSubprocessRunner(SandboxPolicy(limits=limits))


def test_local_runner_implements_the_shared_protocol():
    runner = create_runner("local")
    assert isinstance(runner, SandboxRunner)
    assert runner.mode == "local"


def test_docker_mode_returns_an_isolated_runner(tmp_path):
    runner = create_runner("docker")
    assert isinstance(runner, SandboxRunner)
    assert runner.mode == "docker"

    command = runner.build_command(
        tmp_path, ["-m", "pytest", "-q"], "redline-test-container"
    )
    pairs = list(zip(command, command[1:], strict=False))
    assert ("--network", "none") in pairs
    assert "--read-only" in command
    assert ("--cap-drop", "ALL") in pairs
    assert ("--security-opt", "no-new-privileges") in pairs
    assert ("--user", "10001:10001") in pairs
    assert ("--pids-limit", "64") in pairs
    assert ("--memory", "256m") in pairs
    assert ("--cpus", "0.5") in pairs
    assert ("--rm",) in list(zip(command, strict=False))
    assert ("--name", "redline-test-container") in pairs
    assert (
        "--mount",
        f"type=bind,source={tmp_path.resolve()},target=/workspace",
    ) in pairs
    assert command[-5:] == [
        "redline-sandbox:local",
        "python",
        "-m",
        "pytest",
        "-q",
    ]

    sandbox_env = [
        command[index + 1]
        for index, value in enumerate(command[:-1])
        if value == "--env"
    ]
    assert "REDLINE_SANDBOX=1" in sandbox_env
    assert all(
        "SECRET" not in entry and "TOKEN" not in entry and "DATABASE_URL" not in entry
        for entry in sandbox_env
    )

    with pytest.raises(ValueError, match="Unknown runner mode"):
        create_runner("cloud")


def test_docker_runner_reports_a_missing_cli(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "redline_runner.docker.shutil.which", lambda _name: None
    )
    runner = create_runner("docker")
    with pytest.raises(SandboxError, match="Docker CLI is not installed"):
        runner.run_python(tmp_path, ["-c", "print('never runs')"])


def test_environment_is_allowlisted_and_host_secrets_do_not_reach_the_child(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("REDLINE_SECRET_TOKEN", "do-not-leak-this-value")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "also-do-not-leak")
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@db/app")

    env = sandbox_environment()
    assert "REDLINE_SECRET_TOKEN" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "DATABASE_URL" not in env
    assert env["REDLINE_SANDBOX"] == "1"
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"

    code = (
        "import os; "
        "print('sandbox=' + str(os.environ.get('REDLINE_SANDBOX'))); "
        "print('token=' + str(os.environ.get('REDLINE_SECRET_TOKEN'))); "
        "print('Authorization: Bearer supersecret123456')"
    )
    result = _runner().run_python(tmp_path, ["-c", code])
    assert isinstance(result, CommandResult)
    assert result.mode == "local"
    assert result.exit_code == 0
    assert result.timed_out is False
    assert "sandbox=1" in result.stdout
    assert "do-not-leak-this-value" not in result.stdout
    assert "supersecret123456" not in result.stdout
    assert "Authorization: [REDACTED]" in result.stdout


def test_nonzero_exit_code_is_returned(tmp_path):
    result = _runner().run_python(tmp_path, ["-c", "raise SystemExit(1)"])
    assert result.exit_code == 1
    assert result.timed_out is False


def test_wall_clock_timeout_kills_a_sleeping_process(tmp_path):
    runner = _runner(wall_timeout_s=1.0)
    result = runner.run_python(tmp_path, ["-c", "import time; time.sleep(30)"])
    assert result.timed_out is True
    assert result.exit_code != 0
    assert result.duration_ms < 10_000


def test_output_is_strictly_capped(tmp_path):
    runner = _runner(max_output_bytes=256)
    result = runner.run_python(tmp_path, ["-c", "print('A' * 5000)"])
    assert result.exit_code == 0
    assert result.output_truncated is True
    assert result.stdout.count("A") <= 256
    assert "output truncated at 256 bytes" in result.stdout
    assert len(result.stdout) < 512


def test_output_cap_applies_to_stderr_too(tmp_path):
    runner = _runner(max_output_bytes=256)
    code = "import sys; sys.stderr.write('E' * 5000)"
    result = runner.run_python(tmp_path, ["-c", code])
    assert result.exit_code == 0
    assert result.output_truncated is True
    assert result.stderr.startswith("E" * 256)
    assert not result.stderr.startswith("E" * 257)
    assert "output truncated at 256 bytes" in result.stderr


def test_missing_working_directory_is_rejected(tmp_path):
    runner = _runner()
    with pytest.raises(SandboxError, match="does not exist"):
        runner.run_python(tmp_path / "missing", ["-c", "print('never runs')"])


@pytest.mark.parametrize(
    "overrides",
    [
        {"wall_timeout_s": 0},
        {"wall_timeout_s": 301},
        {"cpu_cores": 0},
        {"memory_mb": 1},
        {"pids_limit": 0},
        {"nofile_limit": 1},
        {"max_file_bytes": 1},
        {"max_output_bytes": 1},
    ],
)
def test_resource_limits_reject_unsafe_values(overrides):
    with pytest.raises(ValueError):
        replace(ResourceLimits(), **overrides)
