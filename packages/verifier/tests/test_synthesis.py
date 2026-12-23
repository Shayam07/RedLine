from types import SimpleNamespace

import pytest

from redline_verifier import synthesize_exploit_test, synthesize_exploit_tests
from conftest import candidate_for


def test_all_three_fixture_candidates_get_exploit_tests(candidates):
    tests = synthesize_exploit_tests(candidates)

    assert len(tests) == 3
    assert {test.rule_id for test in tests} == {
        "REDLINE-BOLA-001",
        "REDLINE-AUTH-001",
        "REDLINE-SQLI-001",
    }
    assert {test.file_name for test in tests} == {
        "test_redline_bola_001.py",
        "test_redline_auth_001.py",
        "test_redline_sqli_001.py",
    }


@pytest.mark.parametrize(
    ("category", "rule_id", "marker"),
    [
        ("bola", "REDLINE-BOLA-001", '"/api/invoices/201"'),
        ("missing_auth", "REDLINE-AUTH-001", '"/api/admin/users/2/deactivate"'),
        ("sqli", "REDLINE-SQLI-001", '"q": "\' OR 1=1 -- "'),
    ],
)
def test_generated_tests_are_self_contained_and_target_the_route(
    candidates, category, rule_id, marker
):
    candidate = candidate_for(candidates, category)
    test = synthesize_exploit_test(candidate)

    assert test is not None
    assert test.rule_id == rule_id
    assert test.finding_key == candidate.key
    assert marker in test.content
    assert "from app.main import app" in test.content
    assert "from app.database import reset_db" in test.content
    assert "from conftest" not in test.content
    assert "def test_" in test.content
    assert "assert " in test.content


def test_unknown_rule_is_not_given_a_test():
    candidate = SimpleNamespace(
        key="REDLINE-OTHER-001:GET:/api/other",
        rule_id="REDLINE-OTHER-001",
        category="other",
        method="GET",
        path="/api/other",
        function_name="other",
        metadata={},
    )
    assert synthesize_exploit_test(candidate) is None


def test_bola_template_requires_matching_metadata(candidates):
    candidate = candidate_for(candidates, "bola")
    wrong = SimpleNamespace(
        key=candidate.key,
        rule_id=candidate.rule_id,
        category=candidate.category,
        method=candidate.method,
        path=candidate.path,
        function_name=candidate.function_name,
        metadata={**candidate.metadata, "table": "users"},
    )
    assert synthesize_exploit_test(wrong) is None
