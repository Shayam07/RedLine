import shutil
from types import SimpleNamespace

import pytest

from redline_verifier import (
    PatchApplyError,
    PatchRecipeError,
    apply_patch,
    build_repair_proposal,
)
from conftest import FIXTURE, candidate_for


def _copy_fixture(tmp_path):
    work = tmp_path / "target"
    shutil.copytree(
        FIXTURE,
        work,
        ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"),
    )
    return work


def _changed_lines(patch: str) -> tuple[list[str], list[str]]:
    added: list[str] = []
    removed: list[str] = []
    for line in patch.splitlines():
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+"):
            added.append(line[1:])
        elif line.startswith("-"):
            removed.append(line[1:])
    return added, removed


@pytest.mark.parametrize(
    ("category", "expected_present", "expected_absent"),
    [
        (
            "bola",
            '{"invoice_id": invoice_id, "owner_id": user.id}',
            None,
        ),
        (
            "missing_auth",
            "_admin: User = Depends(require_admin),",
            None,
        ),
        (
            "sqli",
            'db.execute(text(query), {"pattern": f"%{q}%"})',
            'query = f"SELECT',
        ),
    ],
)
def test_repair_is_a_small_single_file_diff_that_git_apply_accepts(
    candidates, tmp_path, category, expected_present, expected_absent
):
    candidate = candidate_for(candidates, category)
    proposal = build_repair_proposal(candidate, FIXTURE)

    assert proposal is not None
    assert proposal.finding_key == candidate.key
    assert proposal.file_path == "app/main.py"
    assert [line for line in proposal.patch.splitlines() if line.startswith("diff --git")] == [
        "diff --git a/app/main.py b/app/main.py"
    ]
    assert "--- a/app/main.py" in proposal.patch
    assert "+++ b/app/main.py" in proposal.patch

    added, removed = _changed_lines(proposal.patch)
    assert 1 <= len(added) <= 2
    assert len(removed) <= 2

    work = _copy_fixture(tmp_path)
    untouched = {
        path: (work / path).read_bytes()
        for path in ("app/auth.py", "app/database.py", "tests/test_api.py")
    }
    before = (work / "app/main.py").read_text(encoding="utf-8")

    apply_patch(work, proposal.patch)

    assert (work / ".git").is_dir()
    after = (work / "app/main.py").read_text(encoding="utf-8")
    assert after != before
    assert expected_present in after
    if expected_absent is not None:
        assert expected_absent not in after
    for path, content in untouched.items():
        assert (work / path).read_bytes() == content


def test_bola_patch_adds_an_ownership_predicate_to_the_query(candidates):
    candidate = candidate_for(candidates, "bola")
    proposal = build_repair_proposal(candidate, FIXTURE)

    assert proposal is not None
    assert "AND owner_id = :owner_id" in proposal.patch


def test_auth_patch_does_not_change_other_routes(candidates):
    candidate = candidate_for(candidates, "missing_auth")
    proposal = build_repair_proposal(candidate, FIXTURE)

    assert proposal is not None
    added, removed = _changed_lines(proposal.patch)
    assert added == ["    _admin: User = Depends(require_admin),"]
    assert removed == []


def test_invalid_patch_is_rejected_and_leaves_source_unchanged(tmp_path):
    work = _copy_fixture(tmp_path)
    before = (work / "app/main.py").read_bytes()
    bad_patch = (
        "diff --git a/app/main.py b/app/main.py\n"
        "--- a/app/main.py\n"
        "+++ b/app/main.py\n"
        "@@ -1,3 +1,3 @@\n"
        "-this context does not exist\n"
        "+replacement\n"
    )

    with pytest.raises(PatchApplyError, match="git apply"):
        apply_patch(work, bad_patch)

    assert (work / "app/main.py").read_bytes() == before


@pytest.mark.parametrize("patch", ["", "   \n", None])
def test_empty_patch_is_rejected(tmp_path, patch):
    work = _copy_fixture(tmp_path)
    with pytest.raises(PatchApplyError, match="empty"):
        apply_patch(work, patch)


def test_missing_patch_directory_is_rejected(tmp_path):
    with pytest.raises(PatchApplyError, match="does not exist"):
        apply_patch(tmp_path / "missing", "diff --git a/x b/x\n")


def test_recipe_mismatch_raises_instead_of_building_a_bad_patch(candidates, tmp_path):
    candidate = candidate_for(candidates, "bola")
    source = tmp_path / "app" / "main.py"
    source.parent.mkdir(parents=True)
    source.write_text("# a different application\n", encoding="utf-8")

    with pytest.raises(PatchRecipeError, match="expected snippet once"):
        build_repair_proposal(candidate, tmp_path)


def test_unknown_candidate_has_no_repair_proposal(tmp_path):
    candidate = SimpleNamespace(
        key="REDLINE-OTHER-001:GET:/api/other",
        rule_id="REDLINE-OTHER-001",
        category="other",
        method="GET",
        path="/api/other",
        function_name="other",
        metadata={},
    )
    assert build_repair_proposal(candidate, tmp_path) is None
