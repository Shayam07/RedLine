"""Strict verification gate for patch outcomes.

A patch is VERIFIED only when all of these conditions hold:

1. The exploit test reproduces the issue on the baseline (exit 0).
2. The existing regression suite passes on the baseline (exit 0).
3. Patch evidence is present.
4. The same exploit test fails on the patched target (exit exactly 1).
5. The regression suite passes on the patched target (exit 0).

No command may time out. A timeout always fails its check, even when the
reported exit code happens to look correct.
"""

from __future__ import annotations

from .models import CommandOutcome, FindingState, GateCheck, GateDecision


def _exit_check(
    name: str,
    label: str,
    outcome: CommandOutcome,
    expected: int,
) -> GateCheck:
    if outcome.timed_out:
        return GateCheck(name, False, f"{label} timed out; expected exit {expected}.")
    passed = outcome.exit_code == expected
    return GateCheck(
        name,
        passed,
        f"{label} exited {outcome.exit_code}; expected exit {expected}.",
    )


def evaluate_verification_gate(
    *,
    patch: str | None,
    baseline_exploit: CommandOutcome,
    baseline_regression: CommandOutcome,
    patched_exploit: CommandOutcome,
    patched_regression: CommandOutcome,
) -> GateDecision:
    """Evaluate all gate conditions and return an evidence-backed decision."""
    patch_present = bool(patch and patch.strip())

    checks = (
        _exit_check(
            "baseline_exploit_reproduced",
            "Baseline exploit test",
            baseline_exploit,
            0,
        ),
        _exit_check(
            "baseline_regression_passes",
            "Baseline regression suite",
            baseline_regression,
            0,
        ),
        GateCheck(
            "patch_present",
            patch_present,
            "Non-empty patch evidence is present."
            if patch_present
            else "Patch evidence is missing or empty.",
        ),
        _exit_check(
            "patched_exploit_fails",
            "Patched exploit test",
            patched_exploit,
            1,
        ),
        _exit_check(
            "patched_regression_passes",
            "Patched regression suite",
            patched_regression,
            0,
        ),
    )

    confirmed = checks[0].passed
    verified = all(check.passed for check in checks)
    if verified:
        state = FindingState.VERIFIED
    elif confirmed and patch_present:
        state = FindingState.PATCHED
    elif confirmed:
        state = FindingState.CONFIRMED
    else:
        state = FindingState.UNVERIFIED

    reasons = tuple(
        f"{check.name}: {check.detail}" for check in checks if not check.passed
    )
    return GateDecision(
        state=state,
        confirmed=confirmed,
        verified=verified,
        checks=checks,
        reasons=reasons,
    )
