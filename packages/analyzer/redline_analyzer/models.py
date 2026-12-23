"""Data models returned by the deterministic analyzer."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Endpoint:
    """One route found in the target application."""

    method: str
    path: str
    function_name: str
    file_path: str
    line: int
    operation_id: str
    summary: str
    auth: str
    auth_dependencies: tuple[str, ...] = ()
    db_sink: str = "none"
    risk: str = "clean"
    finding_keys: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "function_name": self.function_name,
            "file_path": self.file_path,
            "line": self.line,
            "operation_id": self.operation_id,
            "summary": self.summary,
            "auth": self.auth,
            "auth_dependencies": list(self.auth_dependencies),
            "db_sink": self.db_sink,
            "risk": self.risk,
            "finding_keys": list(self.finding_keys),
        }


@dataclass(frozen=True)
class CandidateFinding:
    """A deterministic hypothesis. It is not proof of a vulnerability."""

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
    confidence: str = "high"
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.rule_id}:{self.method}:{self.path}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "rule_id": self.rule_id,
            "category": self.category,
            "title": self.title,
            "severity": self.severity,
            "method": self.method,
            "path": self.path,
            "function_name": self.function_name,
            "file_path": self.file_path,
            "line": self.line,
            "description": self.description,
            "remediation": self.remediation,
            "confidence": self.confidence,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class AnalysisResult:
    """Endpoints and candidate findings for one target snapshot."""

    endpoints: tuple[Endpoint, ...] = ()
    candidates: tuple[CandidateFinding, ...] = ()

    @property
    def clean_endpoints(self) -> tuple[Endpoint, ...]:
        return tuple(endpoint for endpoint in self.endpoints if endpoint.risk == "clean")

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoints": [endpoint.to_dict() for endpoint in self.endpoints],
            "candidates": [candidate.to_dict() for candidate in self.candidates],
        }
