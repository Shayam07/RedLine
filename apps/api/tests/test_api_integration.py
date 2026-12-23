from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi.testclient import TestClient

from redline_api import create_app
from redline_api.config import Settings
from conftest import FIXTURE, ROOT, wait_until


def parse_sse(text: str) -> list[tuple[str, dict[str, Any]]]:
    frames: list[tuple[str, dict[str, Any]]] = []
    for block in text.strip().split("\n\n"):
        event_name: str | None = None
        data: dict[str, Any] | None = None
        for line in block.splitlines():
            if line.startswith("event: "):
                event_name = line[len("event: ") :]
            elif line.startswith("data: "):
                data = json.loads(line[len("data: ") :])
        if event_name and data is not None:
            frames.append((event_name, data))
    return frames


@pytest.fixture(scope="module")
def api_env(tmp_path_factory: pytest.TempPathFactory):
    db_dir = tmp_path_factory.mktemp("redline-api")
    database_url = f"sqlite:///{(db_dir / 'api.db').as_posix()}"
    settings = Settings(
        database_url=database_url,
        workspace_root=ROOT,
        default_target=FIXTURE,
        runner_mode="local",
        max_workers=2,
        sse_heartbeat_s=1.0,
    )
    app = create_app(settings)
    with TestClient(app) as client:
        response = client.post(
            "/api/runs", json={"target_path": "fixtures/fastapi-vuln-demo"}
        )
        assert response.status_code == 202, response.text
        run_id = response.json()["id"]

        def run_done() -> dict[str, Any] | None:
            current = client.get(f"/api/runs/{run_id}")
            assert current.status_code == 200, current.text
            body = current.json()
            if body["status"] in ("completed", "failed"):
                return body
            return None

        run = wait_until(run_done, timeout=180.0, interval=0.25)
        yield {"client": client, "run": run, "run_id": run_id}


def test_full_scan_completes_with_three_verified_findings(api_env):
    client: TestClient = api_env["client"]
    run_id: str = api_env["run_id"]
    run = api_env["run"]

    assert run["status"] == "completed", run
    assert run["error"] is None
    assert run["runner_mode"] == "local"
    assert run["endpoint_count"] == 6
    assert run["candidate_count"] == 3
    assert run["verified_count"] == 3
    assert run["started_at"] is not None
    assert run["finished_at"] is not None

    endpoints = run["endpoints"]
    assert len(endpoints) == 6
    by_path = {(item["method"], item["path"]): item for item in endpoints}
    assert by_path[("GET", "/api/health")]["risk"] == "clean"
    assert by_path[("GET", "/api/invoices")]["risk"] == "clean"
    assert by_path[("GET", "/api/profile")]["risk"] == "clean"
    assert by_path[("GET", "/api/invoices/{invoice_id}")]["risk"] == "high"
    assert (
        by_path[("POST", "/api/admin/users/{user_id}/deactivate")]["risk"] == "high"
    )
    assert by_path[("GET", "/api/projects/search")]["risk"] == "high"

    response = client.get(f"/api/runs/{run_id}/findings")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["run_id"] == run_id
    assert body["total"] == 3
    findings = body["findings"]
    assert len(findings) == 3
    assert {finding["rule_id"] for finding in findings} == {
        "REDLINE-BOLA-001",
        "REDLINE-AUTH-001",
        "REDLINE-SQLI-001",
    }
    assert {finding["state"] for finding in findings} == {"VERIFIED"}
    allowed = {"HYPOTHESIZED", "CONFIRMED", "PATCHED", "VERIFIED", "UNVERIFIED"}
    assert all(finding["state"] in allowed for finding in findings)


def test_each_finding_evidence_has_captured_artifact_and_passed_gate(api_env):
    client: TestClient = api_env["client"]
    run_id: str = api_env["run_id"]
    findings = client.get(f"/api/runs/{run_id}/findings").json()["findings"]

    for finding in findings:
        response = client.get(f"/api/findings/{finding['id']}/evidence")
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["finding_id"] == finding["id"]
        assert body["run_id"] == run_id
        assert body["rule_id"] == finding["rule_id"]
        assert body["state"] == "VERIFIED"
        assert body["verified"] is True
        assert body["attempts"]
        assert body["latest"] == body["attempts"][-1]

        first = body["attempts"][0]
        assert first["attempt"] == 1
        assert first["state"] == "VERIFIED"
        assert first["artifact_captured"] is True
        assert first["error"] is None

        artifact = first["exploit_test"]
        assert artifact is not None
        assert artifact["file_name"].startswith("test_redline_")
        assert "def test_" in artifact["content"]
        assert "TestClient" in artifact["content"]

        repair = first["repair"]
        assert repair is not None
        assert repair["patch"].startswith("diff --git a/app/main.py b/app/main.py")
        assert repair["summary"]

        baseline_exploit = first["baseline_exploit"]
        baseline_regression = first["baseline_regression"]
        patched_exploit = first["patched_exploit"]
        patched_regression = first["patched_regression"]
        for outcome in (
            baseline_exploit,
            baseline_regression,
            patched_exploit,
            patched_regression,
        ):
            assert outcome["timed_out"] is False
            assert outcome["mode"] == "local"
        assert baseline_exploit["exit_code"] == 0
        assert "1 passed" in baseline_exploit["stdout"]
        assert baseline_regression["exit_code"] == 0
        assert "6 passed" in baseline_regression["stdout"]
        assert patched_exploit["exit_code"] == 1
        assert "1 failed" in patched_exploit["stdout"]
        assert patched_regression["exit_code"] == 0
        assert "6 passed" in patched_regression["stdout"]

        gate = first["gate"]
        assert gate["state"] == "VERIFIED"
        assert gate["confirmed"] is True
        assert gate["verified"] is True
        assert gate["reasons"] == []
        assert len(gate["checks"]) == 5
        assert all(check["passed"] is True for check in gate["checks"])

        # The original fixture must stay unchanged by API runs.
        assert not (FIXTURE / ".redline_tests").exists()


def test_sse_logs_replay_sanitized_events(api_env):
    client: TestClient = api_env["client"]
    run_id: str = api_env["run_id"]

    response = client.get(f"/api/runs/{run_id}/logs")
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/event-stream")
    frames = parse_sse(response.text)
    assert frames
    events = [name for name, _ in frames]
    assert events[0] == "run.started"
    assert "analysis.completed" in events
    assert "endpoint.mapped" in events
    assert events.count("finding.hypothesized") == 3
    assert events.count("finding.verified") >= 3
    assert events[-1] == "run.completed"

    ids = [data["id"] for _, data in frames]
    assert ids == sorted(ids)
    completed = frames[-1][1]
    assert completed["data"]["candidate_count"] == 3
    assert completed["data"]["verified_count"] == 3
    assert "demo-token" not in response.text
    assert "Authorization" not in response.text


def test_reverify_appends_evidence_and_guards_concurrent_requests(api_env):
    client: TestClient = api_env["client"]
    run_id: str = api_env["run_id"]
    findings = client.get(f"/api/runs/{run_id}/findings").json()["findings"]
    finding = next(item for item in findings if item["rule_id"] == "REDLINE-SQLI-001")
    finding_id = finding["id"]

    before = client.get(f"/api/findings/{finding_id}/evidence").json()
    initial_attempts = len(before["attempts"])

    started = client.post(f"/api/findings/{finding_id}/reverify")
    assert started.status_code == 202, started.text
    payload = started.json()
    assert payload["finding_id"] == finding_id
    assert payload["run_id"] == run_id
    assert payload["status"] == "queued"

    duplicate = client.post(f"/api/findings/{finding_id}/reverify")
    assert duplicate.status_code == 409, duplicate.text

    def reverify_done() -> dict[str, Any] | None:
        current = client.get(f"/api/findings/{finding_id}/evidence")
        assert current.status_code == 200, current.text
        body = current.json()
        if len(body["attempts"]) > initial_attempts:
            return body
        return None

    after = wait_until(reverify_done, timeout=90.0, interval=0.25)
    assert len(after["attempts"]) == initial_attempts + 1
    assert after["state"] == "VERIFIED"
    assert after["verified"] is True
    latest = after["latest"]
    assert latest["attempt"] == initial_attempts + 1
    assert latest["state"] == "VERIFIED"
    assert latest["artifact_captured"] is True
    assert latest["baseline_exploit"]["exit_code"] == 0
    assert latest["patched_exploit"]["exit_code"] == 1
    assert latest["patched_regression"]["exit_code"] == 0
    assert latest["gate"]["verified"] is True

    logs = client.get(f"/api/runs/{run_id}/logs")
    assert logs.status_code == 200
    log_events = [name for name, _ in parse_sse(logs.text)]
    assert "reverify.started" in log_events
    assert "finding.reverified" in log_events
    assert log_events[-1] in ("run.completed", "finding.reverified")


def test_unknown_resources_return_404(api_env):
    client: TestClient = api_env["client"]
    assert client.get("/api/runs/does-not-exist").status_code == 404
    assert client.get("/api/runs/does-not-exist/findings").status_code == 404
    assert client.get("/api/runs/does-not-exist/logs").status_code == 404
    assert client.get("/api/findings/does-not-exist/evidence").status_code == 404
    assert client.post("/api/findings/does-not-exist/reverify").status_code == 404
    assert client.get("/api/health").json() == {"status": "ok", "service": "redline-api"}
