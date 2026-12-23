"""Minimal repair recipes and git-apply patch handling."""

from __future__ import annotations

import difflib
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import RepairProposal


class PatchError(RuntimeError):
    """Base class for patch generation and application errors."""


class PatchRecipeError(PatchError):
    """The target source does not match the expected repair recipe."""


class PatchApplyError(PatchError):
    """git apply rejected the patch or could not run."""


@dataclass(frozen=True)
class _Recipe:
    rule_id: str
    method: str
    path: str
    file_path: str
    summary: str
    replacements: tuple[tuple[str, str], ...]


_BOLA_RECIPE = _Recipe(
    rule_id="REDLINE-BOLA-001",
    method="GET",
    path="/api/invoices/{invoice_id}",
    file_path="app/main.py",
    summary="Bind the caller id and require invoice ownership in the lookup.",
    replacements=(
        (
            '            {"invoice_id": invoice_id},\n',
            '            {"invoice_id": invoice_id, "owner_id": user.id},\n',
        ),
        (
            '                "FROM invoices WHERE id = :invoice_id"\n',
            '                "FROM invoices WHERE id = :invoice_id AND owner_id = :owner_id"\n',
        ),
    ),
)

_AUTH_RECIPE = _Recipe(
    rule_id="REDLINE-AUTH-001",
    method="POST",
    path="/api/admin/users/{user_id}/deactivate",
    file_path="app/main.py",
    summary="Require an authenticated administrator for account deactivation.",
    replacements=(
        (
            "def deactivate_user(\n"
            "    user_id: int,\n"
            "    db: Session = Depends(get_db),\n"
            ") -> DeactivateOut:\n",
            "def deactivate_user(\n"
            "    user_id: int,\n"
            "    _admin: User = Depends(require_admin),\n"
            "    db: Session = Depends(get_db),\n"
            ") -> DeactivateOut:\n",
        ),
    ),
)

_SQLI_RECIPE = _Recipe(
    rule_id="REDLINE-SQLI-001",
    method="GET",
    path="/api/projects/search",
    file_path="app/main.py",
    summary="Bind the search pattern as a SQL parameter instead of interpolation.",
    replacements=(
        (
            '    query = f"SELECT id, name, owner_id, classification, summary FROM projects WHERE name LIKE \'%{q}%\'"\n'
            '    rows = db.execute(text(query)).mappings().all()\n',
            '    query = "SELECT id, name, owner_id, classification, summary FROM projects WHERE name LIKE :pattern"\n'
            '    rows = db.execute(text(query), {"pattern": f"%{q}%"}).mappings().all()\n',
        ),
    ),
)


def _candidate_key(candidate: Any) -> str:
    key = getattr(candidate, "key", None)
    if isinstance(key, str) and key:
        return key
    return (
        f"{getattr(candidate, 'rule_id', '')}:"
        f"{getattr(candidate, 'method', '')}:"
        f"{getattr(candidate, 'path', '')}"
    )


def _recipe_for(candidate: Any) -> _Recipe | None:
    rule_id = str(getattr(candidate, "rule_id", ""))
    method = str(getattr(candidate, "method", "")).upper()
    path = str(getattr(candidate, "path", ""))
    metadata = getattr(candidate, "metadata", None) or {}
    if not isinstance(metadata, dict):
        metadata = {}

    if (
        rule_id == "REDLINE-BOLA-001"
        and method == "GET"
        and path == "/api/invoices/{invoice_id}"
        and metadata.get("table") == "invoices"
        and metadata.get("identifier_param") == "invoice_id"
    ):
        return _BOLA_RECIPE
    if (
        rule_id == "REDLINE-AUTH-001"
        and method == "POST"
        and path == "/api/admin/users/{user_id}/deactivate"
        and getattr(candidate, "function_name", "") == "deactivate_user"
    ):
        return _AUTH_RECIPE
    if (
        rule_id == "REDLINE-SQLI-001"
        and method == "GET"
        and path == "/api/projects/search"
        and metadata.get("table") == "projects"
    ):
        return _SQLI_RECIPE
    return None


def _unified_diff(file_path: str, before: str, after: str) -> str:
    diff = "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            n=3,
        )
    )
    if not diff:
        return ""
    return f"diff --git a/{file_path} b/{file_path}\n{diff}"


def build_repair_proposal(candidate: Any, target_dir: str | Path) -> RepairProposal | None:
    """Build a minimal unified diff for a supported candidate, else None."""
    recipe = _recipe_for(candidate)
    if recipe is None:
        return None

    root = Path(target_dir).resolve()
    source_path = root / recipe.file_path
    try:
        before = source_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PatchRecipeError(
            f"Cannot read repair target {recipe.file_path}: {exc}"
        ) from exc

    after = before
    for old, new in recipe.replacements:
        occurrences = after.count(old)
        if occurrences != 1:
            raise PatchRecipeError(
                f"Repair recipe for {recipe.rule_id} expected snippet once in "
                f"{recipe.file_path}, found {occurrences}."
            )
        after = after.replace(old, new, 1)

    patch = _unified_diff(recipe.file_path, before, after)
    if not patch:
        raise PatchRecipeError(f"Repair recipe for {recipe.rule_id} made no change.")
    return RepairProposal(
        finding_key=_candidate_key(candidate),
        rule_id=recipe.rule_id,
        file_path=recipe.file_path,
        summary=recipe.summary,
        patch=patch,
    )


def _run_git(workdir: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=str(workdir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def apply_patch(workdir: str | Path, patch_text: str | None) -> None:
    """Check and apply a unified diff in ``workdir`` with git apply.

    The workdir gets a local ``.git`` directory when it has none. This keeps
    git apply from silently skipping the patch outside a repository.
    """
    work = Path(workdir).resolve()
    if not work.is_dir():
        raise PatchApplyError(f"Patch working directory does not exist: {work}")
    if not patch_text or not patch_text.strip():
        raise PatchApplyError("Patch is empty.")
    if shutil.which("git") is None:
        raise PatchApplyError("git is not installed or not on PATH.")

    if not (work / ".git").exists():
        init = _run_git(work, ["git", "init", "-q"])
        if init.returncode != 0:
            raise PatchApplyError(
                "git init failed: " + (init.stderr or init.stdout).strip()
            )

    handle = tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        newline="\n",
        suffix=".patch",
        delete=False,
    )
    try:
        with handle:
            handle.write(patch_text)
        prefix = ["git", "-c", "core.autocrlf=false", "apply"]
        check = _run_git(work, [*prefix, "--check", handle.name])
        if check.returncode != 0:
            raise PatchApplyError(
                "git apply --check rejected the patch: "
                + (check.stderr or check.stdout).strip()
            )

        applied = _run_git(work, [*prefix, handle.name])
        if applied.returncode != 0:
            raise PatchApplyError(
                "git apply failed: " + (applied.stderr or applied.stdout).strip()
            )
    finally:
        try:
            os.unlink(handle.name)
        except OSError:
            pass
