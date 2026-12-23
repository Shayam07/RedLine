from types import SimpleNamespace

import pytest

from redline_runner import LocalSubprocessRunner
from redline_verifier import (
    FindingState,
    UnsupportedFindingError,
    verify_candidate,
)
from conftest import FIXTURE, candidate_for


@pytest.mark.parametrize("category", ["bola", "missing_auth", "sqli"])
def test_fixture_findings_are_confirmed_then_patched_then_verified(candidates, category):
    candidate = candidate_for(candidates, category)
    main_before = (FIXTURE / "app" / "main.py").read_bytes()

    result = verify_candidate(candidate, FIXTURE, LocalSubprocessRunner())

    assert result.decision.state is FindingState.VERIFIED
    assert result.decision.confirmed is True
    assert result.decision.verified is True
    assert result.decision.reasons == ()

    assert result.baseline_exploit.exit_code == 0
    assert result.patched_exploit.exit_code == 1
    assert result.baseline_regression.exit_code == 0
    assert result.patched_regression.exit_code == 0
    for outcome in (
        result.baseline_exploit,
        result.patched_exploit,
        result.baseline_regression,
        result.patched_regression,
    ):
        assert outcome.timed_out is False
        assert outcome.mode == "local"

    assert "1 passed" in result.baseline_exploit.stdout
    assert "1 failed" in result.patched_exploit.stdout
    assert "6 passed" in result.baseline_regression.stdout
    assert "6 passed" in result.patched_regression.stdout

    assert result.repair.patch in result.to_dict()["repair"]["patch"]
    payload = result.to_dict()
    assert payload["decision"]["state"] == "VERIFIED"
    assert payload["candidate"]["category"] == category
    assert payload["exploit_test"]["content"] == result.exploit_test.content

    # The original target must stay clean and unchanged.
    assert (FIXTURE / "app" / "main.py").read_bytes() == main_before
    assert not (FIXTURE / ".redline_tests").exists()


def test_unknown_candidate_is_rejected_without_running_tests():
    candidate = SimpleNamespace(
        key="REDLINE-OTHER-001:GET:/api/other",
        rule_id="REDLINE-OTHER-001",
        category="other",
        method="GET",
        path="/api/other",
        function_name="other",
        metadata={},
    )

    with pytest.raises(UnsupportedFindingError, match="exploit test template"):
        verify_candidate(candidate, FIXTURE, LocalSubprocessRunner())
