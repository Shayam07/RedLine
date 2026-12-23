"""Pydantic request and response schemas for the Redline API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict


class RunCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_path: str | None = None


class EndpointRead(BaseModel):
    method: str
    path: str
    function_name: str
    file_path: str
    line: int
    operation_id: str
    summary: str
    auth: str
    auth_dependencies: list[str]
    db_sink: str
    risk: str
    finding_keys: list[str]


class RunRead(BaseModel):
    id: str
    target_path: str
    runner_mode: str
    status: str
    error: str | None
    created_at: str | None
    started_at: str | None
    finished_at: str | None
    endpoint_count: int
    candidate_count: int
    verified_count: int
    endpoints: list[EndpointRead]


class FindingRead(BaseModel):
    id: str
    run_id: str
    finding_key: str
    rule_id: str
    category: str
    title: str
    severity: str
    method: str
    path: str
    function_name: str
    file_path: str
    line: int
    description: str
    remediation: str
    confidence: str
    state: str
    created_at: str | None
    updated_at: str | None


class FindingsResponse(BaseModel):
    run_id: str
    total: int
    findings: list[FindingRead]


class EvidenceAttemptRead(BaseModel):
    id: int
    finding_id: str
    attempt: int
    state: str
    artifact_captured: bool
    error: str | None
    exploit_test: dict[str, Any] | None
    repair: dict[str, Any] | None
    baseline_exploit: dict[str, Any] | None
    baseline_regression: dict[str, Any] | None
    patched_exploit: dict[str, Any] | None
    patched_regression: dict[str, Any] | None
    gate: dict[str, Any] | None
    created_at: str | None


class EvidenceResponse(BaseModel):
    finding_id: str
    run_id: str
    finding_key: str
    rule_id: str
    state: str
    verified: bool
    latest: EvidenceAttemptRead | None
    attempts: list[EvidenceAttemptRead]


class ReverifyResponse(BaseModel):
    finding_id: str
    run_id: str
    status: str
    state: str
    message: str
