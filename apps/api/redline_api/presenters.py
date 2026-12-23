"""Convert ORM rows into API and SSE payloads."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .models import Finding, FindingEvidence, Run, RunEndpoint, RunLog


def iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def endpoint_to_dict(endpoint: RunEndpoint) -> dict[str, Any]:
    return {
        "method": endpoint.method,
        "path": endpoint.path,
        "function_name": endpoint.function_name,
        "file_path": endpoint.file_path,
        "line": endpoint.line,
        "operation_id": endpoint.operation_id,
        "summary": endpoint.summary,
        "auth": endpoint.auth,
        "auth_dependencies": list(endpoint.auth_dependencies or []),
        "db_sink": endpoint.db_sink,
        "risk": endpoint.risk,
        "finding_keys": list(endpoint.finding_keys or []),
    }


def run_to_dict(run: Run) -> dict[str, Any]:
    return {
        "id": run.id,
        "target_path": run.target_path,
        "runner_mode": run.runner_mode,
        "status": run.status,
        "error": run.error,
        "created_at": iso_utc(run.created_at),
        "started_at": iso_utc(run.started_at),
        "finished_at": iso_utc(run.finished_at),
        "endpoint_count": run.endpoint_count,
        "candidate_count": run.candidate_count,
        "verified_count": run.verified_count,
        "endpoints": [endpoint_to_dict(endpoint) for endpoint in run.endpoints],
    }


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.id,
        "run_id": finding.run_id,
        "finding_key": finding.finding_key,
        "rule_id": finding.rule_id,
        "category": finding.category,
        "title": finding.title,
        "severity": finding.severity,
        "method": finding.method,
        "path": finding.path,
        "function_name": finding.function_name,
        "file_path": finding.file_path,
        "line": finding.line,
        "description": finding.description,
        "remediation": finding.remediation,
        "confidence": finding.confidence,
        "state": finding.state,
        "created_at": iso_utc(finding.created_at),
        "updated_at": iso_utc(finding.updated_at),
    }


def evidence_to_dict(evidence: FindingEvidence) -> dict[str, Any]:
    return {
        "id": evidence.id,
        "finding_id": evidence.finding_id,
        "attempt": evidence.attempt,
        "state": evidence.state,
        "artifact_captured": evidence.artifact_captured,
        "error": evidence.error,
        "exploit_test": evidence.exploit_test,
        "repair": evidence.repair,
        "baseline_exploit": evidence.baseline_exploit,
        "baseline_regression": evidence.baseline_regression,
        "patched_exploit": evidence.patched_exploit,
        "patched_regression": evidence.patched_regression,
        "gate": evidence.gate,
        "created_at": iso_utc(evidence.created_at),
    }


def log_to_event(log: RunLog) -> dict[str, Any]:
    return {
        "id": log.id,
        "run_id": log.run_id,
        "event": log.event,
        "level": log.level,
        "message": log.message,
        "data": log.data,
        "created_at": iso_utc(log.created_at),
    }
