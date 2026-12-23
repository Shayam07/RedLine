import json

import pytest

from redline_verifier import CommandOutcome, FindingState, evaluate_verification_gate

PATCH = "diff --git a/app/main.py b/app/main.py\n--- a/app/main.py\n+++ b/app/main.py\n"


def _outcome(exit_code=0, timed_out=False):
    return CommandOutcome(
        exit_code=exit_code,
        timed_out=timed_out,
        stdout="",
        stderr="",
    )


def _gate(**overrides):
    values = {
        "patch": PATCH,
        "baseline_exploit": _outcome(0),
        "baseline_regression": _outcome(0),
        "patched_exploit": _outcome(1),
        "patched_regression": _outcome(0),
    }
    values.update(overrides)
    return evaluate_verification_gate(**values)


def _failed_names(decision):
    return {check.name for check in decision.failed_checks}


def test_all_conditions_passing_marks_the_patch_verified():
    decision = _gate()

    assert decision.verified is True
    assert decision.confirmed is True
    assert decision.state is FindingState.VERIFIED
    assert decision.reasons == ()
    assert len(decision.checks) == 5
    assert all(check.passed for check in decision.checks)


def test_baseline_exploit_failure_leaves_the_finding_unverified():
    decision = _gate(baseline_exploit=_outcome(1))

    assert decision.verified is False
    assert decision.confirmed is False
    assert decision.state is FindingState.UNVERIFIED
    assert _failed_names(decision) == {"baseline_exploit_reproduced"}


def test_baseline_exploit_timeout_fails_even_with_exit_zero():
    decision = _gate(baseline_exploit=_outcome(0, timed_out=True))

    assert decision.verified is False
    assert decision.state is FindingState.UNVERIFIED
    assert "timed out" in decision.reasons[0]


def test_baseline_regression_failure_blocks_verification():
    decision = _gate(baseline_regression=_outcome(1))

    assert decision.verified is False
    assert decision.confirmed is True
    assert decision.state is FindingState.PATCHED
    assert _failed_names(decision) == {"baseline_regression_passes"}


@pytest.mark.parametrize("exit_code", [0, 2, -9, None])
def test_patched_exploit_must_exit_with_exactly_one(exit_code):
    decision = _gate(patched_exploit=_outcome(exit_code))

    assert decision.verified is False
    assert decision.state is FindingState.PATCHED
    assert _failed_names(decision) == {"patched_exploit_fails"}
    assert f"exited {exit_code}" in decision.reasons[0]


def test_patched_exploit_timeout_fails_even_with_exit_one():
    decision = _gate(patched_exploit=_outcome(1, timed_out=True))

    assert decision.verified is False
    assert decision.state is FindingState.PATCHED
    assert _failed_names(decision) == {"patched_exploit_fails"}
    assert "timed out" in decision.reasons[0]


def test_patched_regression_failure_blocks_verification():
    decision = _gate(patched_regression=_outcome(1))

    assert decision.verified is False
    assert decision.state is FindingState.PATCHED
    assert _failed_names(decision) == {"patched_regression_passes"}


@pytest.mark.parametrize("patch", ["", "   \n", None])
def test_missing_patch_evidence_cannot_be_verified_or_marked_patched(patch):
    decision = _gate(patch=patch)

    assert decision.verified is False
    assert decision.confirmed is True
    assert decision.state is FindingState.CONFIRMED
    assert _failed_names(decision) == {"patch_present"}


def test_decision_dict_is_json_serializable():
    payload = _gate().to_dict()
    encoded = json.dumps(payload)

    assert '"state": "VERIFIED"' in encoded
    assert payload["verified"] is True
    assert [check["name"] for check in payload["checks"]] == [
        "baseline_exploit_reproduced",
        "baseline_regression_passes",
        "patch_present",
        "patched_exploit_fails",
        "patched_regression_passes",
    ]
