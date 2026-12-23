from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from redline_api import create_app
from redline_api.config import Settings
from redline_verifier import (
    CommandOutcome,
    ExploitTest,
    FindingState,
    RepairProposal,
    VerificationResult,
    evaluate_verification_gate,
)
from conftest import FIXTURE, ROOT, wait_until


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        database_url=f"sqlite:///{(tmp_path / 'api.db').as_posix()}",
        workspace_root=ROOT,
        default_target=FIXTURE,
        runner_mode="local",
        max_workers=2,
        sse_heartbeat_s=1.0,
    )


def _result_for(
    candidate: Any,
    *,
    exploit_content: str = "def test_generated():\n    assert True\n",
) -> VerificationResult:
    exploit = ExploitTest(
        finding_key=candidate.key,
        rule_id=candidate.rule_id,
        category=candidate.category,
        method=candidate.method,
        path=candidate.path,
        file_name="test_generated.py",
        content=exploit_content,
    )
    repair = RepairProposal(
        finding_key=candidate.key,
        rule_id=candidate.rule_id,
        file_path="app/main.py",
        summary="Test-only repair.",
        patch="diff --git a/app/main.py b/app/main.py\n--- a/app/main.py\n+++ b/app/main.py\n",
    )
    baseline_exploit = CommandOutcome(0, False, "1 passed", "")
    baseline_regression = CommandOutcome(0, False, "6 passed", "")
    patched_exploit = CommandOutcome(1, False, "1 failed", "")
    patched_regression = CommandOutcome(0, False, "6 passed", "")
    decision = evaluate_verification_gate(
        patch=repair.patch,
        baseline_exploit=baseline_exploit,
        baseline_regression=baseline_regression,
        patched_exploit=patched_exploit,
        patched_regression=patched_regression,
    )
    return VerificationResult(
        candidate=candidate,
        exploit_test=exploit,
        repair=repair,
        baseline_exploit=baseline_exploit,
        baseline_regression=baseline_regression,
        patched_exploit=patched_exploit,
        patched_regression=patched_regression,
        decision=decision,
    )


def _wait_for_run(client: TestClient, run_id: str) -> dict[str, Any]:
    def done() -> dict[str, Any] | None:
        response = client.get(f"/api/runs/{run_id}")
        assert response.status_code == 200
        body = response.json()
        if body["status"] in ("completed", "failed"):
            return body
        return None

    return wait_until(done, timeout=20.0, interval=0.05)


def test_invalid_target_paths_are_rejected(tmp_path):
    app = create_app(_settings(tmp_path))
    with TestClient(app) as client:
        missing = client.post(
            "/api/runs", json={"target_path": "fixtures/does-not-exist"}
        )
        assert missing.status_code == 400
        assert "does not exist" in missing.json()["detail"]

        file_target = client.post("/api/runs", json={"target_path": "README.md"})
        assert file_target.status_code == 400

        extra = client.post("/api/runs", json={"target_path": "x", "unknown": 1})
        assert extra.status_code == 422


def test_verification_error_marks_unverified_and_redacts_logs(tmp_path):
    secret_bearer = "Bearer abcdefgh123456789"
    secret_dsn = "postgresql://alice:hunter2@db.example/redline"
    secret_key = "sk-1234567890abcdefghij"

    def failing_verifier(candidate, target, runner=None):
        raise RuntimeError(
            f"probe failed with {secret_bearer} and {secret_dsn} and {secret_key}"
        )

    app = create_app(_settings(tmp_path), verifier=failing_verifier)
    with TestClient(app) as client:
        created = client.post("/api/runs", json={})
        assert created.status_code == 202, created.text
        run_id = created.json()["id"]
        run = _wait_for_run(client, run_id)
        assert run["status"] == "completed", run
        assert run["error"] is None
        assert run["candidate_count"] == 3
        assert run["verified_count"] == 0

        findings = client.get(f"/api/runs/{run_id}/findings").json()["findings"]
        assert len(findings) == 3
        assert {finding["state"] for finding in findings} == {"UNVERIFIED"}

        for finding in findings:
            evidence = client.get(f"/api/findings/{finding['id']}/evidence").json()
            assert evidence["state"] == "UNVERIFIED"
            assert evidence["verified"] is False
            latest = evidence["latest"]
            assert latest["state"] == "UNVERIFIED"
            assert latest["artifact_captured"] is False
            assert latest["exploit_test"] is None
            assert latest["gate"]["confirmed"] is False
            assert latest["gate"]["verified"] is False
            saved = str(latest)
            assert "hunter2" not in saved
            assert "abcdefgh123456789" not in saved
            assert "sk-1234567890abcdefghij" not in saved
            assert "[REDACTED]" in latest["error"]

        logs = client.get(f"/api/runs/{run_id}/logs")
        assert logs.status_code == 200
        assert "hunter2" not in logs.text
        assert "abcdefgh123456789" not in logs.text
        assert "sk-1234567890abcdefghij" not in logs.text
        assert "[REDACTED]" in logs.text
        assert "finding.verification_failed" in logs.text
        assert "run.completed" in logs.text


def test_missing_artifact_cannot_be_promoted_to_verified(tmp_path):
    def artifactless_verifier(candidate, target, runner=None):
        return _result_for(candidate, exploit_content="")

    app = create_app(_settings(tmp_path), verifier=artifactless_verifier)
    with TestClient(app) as client:
        created = client.post("/api/runs", json={})
        assert created.status_code == 202
        run_id = created.json()["id"]
        run = _wait_for_run(client, run_id)
        assert run["status"] == "completed"
        assert run["verified_count"] == 0

        findings = client.get(f"/api/runs/{run_id}/findings").json()["findings"]
        assert {finding["state"] for finding in findings} == {"UNVERIFIED"}

        for finding in findings:
            evidence = client.get(f"/api/findings/{finding['id']}/evidence").json()
            latest = evidence["latest"]
            assert latest["state"] == "UNVERIFIED"
            assert latest["artifact_captured"] is False
            assert latest["gate"]["state"] == "UNVERIFIED"
            assert latest["gate"]["confirmed"] is False
            assert latest["gate"]["verified"] is False
            assert any(
                "artifact_captured" in reason for reason in latest["gate"]["reasons"]
            )


def test_fake_verified_verifier_still_records_gate_and_evidence(tmp_path):
    def ok_verifier(candidate, target, runner=None):
        result = _result_for(candidate)
        assert result.decision.state is FindingState.VERIFIED
        return result

    app = create_app(_settings(tmp_path), verifier=ok_verifier)
    with TestClient(app) as client:
        created = client.post("/api/runs", json={})
        assert created.status_code == 202
        run_id = created.json()["id"]
        run = _wait_for_run(client, run_id)
        assert run["status"] == "completed"
        assert run["verified_count"] == 3
        findings = client.get(f"/api/runs/{run_id}/findings").json()["findings"]
        assert {finding["state"] for finding in findings} == {"VERIFIED"}
        evidence = client.get(f"/api/findings/{findings[0]['id']}/evidence").json()
        latest = evidence["latest"]
        assert latest["artifact_captured"] is True
        assert latest["exploit_test"]["content"]
        assert latest["gate"]["verified"] is True
        assert len(latest["gate"]["checks"]) == 5
