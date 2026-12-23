"""End-to-end verification of one candidate in an isolated target copy."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Any

from .exploit import synthesize_exploit_test
from .gate import evaluate_verification_gate
from .models import CommandOutcome, RepairProposal, VerificationResult
from .patcher import PatchError, apply_patch, build_repair_proposal


class VerificationError(RuntimeError):
    """Base class for verification orchestration errors."""


class UnsupportedFindingError(VerificationError):
    """No exploit test or repair recipe exists for this candidate."""


def _candidate_key(candidate: Any) -> str:
    key = getattr(candidate, "key", None)
    if isinstance(key, str) and key:
        return key
    return (
        f"{getattr(candidate, 'rule_id', '')}:"
        f"{getattr(candidate, 'method', '')}:"
        f"{getattr(candidate, 'path', '')}"
    )


def _copy_target(source: Path, destination: Path) -> None:
    shutil.copytree(
        source,
        destination,
        ignore=shutil.ignore_patterns(
            ".git",
            ".pytest_cache",
            ".redline_tests",
            "__pycache__",
            ".venv",
            "*.pyc",
        ),
    )


def _default_runner() -> Any:
    try:
        from redline_runner import create_runner
    except ImportError as exc:
        raise VerificationError(
            "No runner was supplied and redline-runner is not installed."
        ) from exc
    return create_runner("local")


def verify_candidate(
    candidate: Any,
    target_dir: str | Path,
    runner: Any | None = None,
    *,
    exploit_test: Any | None = None,
    repair_proposal: RepairProposal | None = None,
) -> VerificationResult:
    """Run baseline tests, apply the repair, run patched tests, then gate.

    The target directory is never modified. All test and patch work happens
    in a temporary copy.
    """
    root = Path(target_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Target directory does not exist: {root}")

    finding_key = _candidate_key(candidate)
    test = exploit_test or synthesize_exploit_test(candidate)
    if test is None:
        raise UnsupportedFindingError(
            f"No exploit test template exists for candidate {finding_key}."
        )

    try:
        repair = repair_proposal or build_repair_proposal(candidate, root)
    except PatchError as exc:
        raise VerificationError(
            f"Could not build a repair for candidate {finding_key}: {exc}"
        ) from exc
    if repair is None:
        raise UnsupportedFindingError(
            f"No repair recipe exists for candidate {finding_key}."
        )

    active_runner = runner or _default_runner()
    exploit_arg = f".redline_tests/{test.file_name}"
    exploit_command = (
        "-m",
        "pytest",
        exploit_arg,
        "-q",
        "-p",
        "no:cacheprovider",
    )
    regression_command = (
        "-m",
        "pytest",
        "tests",
        "-q",
        "-p",
        "no:cacheprovider",
    )

    with tempfile.TemporaryDirectory(
        prefix="redline-verify-", ignore_cleanup_errors=True
    ) as temp_dir:
        work = Path(temp_dir) / "target"
        _copy_target(root, work)
        test_dir = work / ".redline_tests"
        test_dir.mkdir()
        (test_dir / test.file_name).write_text(test.content, encoding="utf-8")

        baseline_exploit = CommandOutcome.from_result(
            active_runner.run_python(work, exploit_command)
        )
        baseline_regression = CommandOutcome.from_result(
            active_runner.run_python(work, regression_command)
        )

        try:
            apply_patch(work, repair.patch)
        except PatchError as exc:
            raise VerificationError(
                f"Could not apply the repair for candidate {finding_key}: {exc}"
            ) from exc

        patched_exploit = CommandOutcome.from_result(
            active_runner.run_python(work, exploit_command)
        )
        patched_regression = CommandOutcome.from_result(
            active_runner.run_python(work, regression_command)
        )

    decision = evaluate_verification_gate(
        patch=repair.patch,
        baseline_exploit=baseline_exploit,
        baseline_regression=baseline_regression,
        patched_exploit=patched_exploit,
        patched_regression=patched_regression,
    )
    return VerificationResult(
        candidate=candidate,
        exploit_test=test,
        repair=repair,
        baseline_exploit=baseline_exploit,
        baseline_regression=baseline_regression,
        patched_exploit=patched_exploit,
        patched_regression=patched_regression,
        decision=decision,
    )
