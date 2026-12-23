"""Data models for exploit tests, repair proposals, and gate decisions."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class FindingState(str, Enum):
    """The only allowed finding states. A gate moves findings upward in order."""

    HYPOTHESIZED = "HYPOTHESIZED"
    CONFIRMED = "CONFIRMED"
    PATCHED = "PATCHED"
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"


@dataclass(frozen=True)
class ExploitTest:
    """A generated pytest file that passes while a vulnerability is present."""

    finding_key: str
    rule_id: str
    category: str
    method: str
    path: str
    file_name: str
    content: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_key": self.finding_key,
            "rule_id": self.rule_id,
            "category": self.category,
            "method": self.method,
            "path": self.path,
            "file_name": self.file_name,
            "content": self.content,
        }


@dataclass(frozen=True)
class RepairProposal:
    """A small unified diff that fixes one candidate finding."""

    finding_key: str
    rule_id: str
    file_path: str
    summary: str
    patch: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_key": self.finding_key,
            "rule_id": self.rule_id,
            "file_path": self.file_path,
            "summary": self.summary,
            "patch": self.patch,
        }


@dataclass(frozen=True)
class CommandOutcome:
    """The parts of a sandboxed command result that the gate inspects."""

    exit_code: int | None
    timed_out: bool
    stdout: str
    stderr: str
    duration_ms: int = 0
    mode: str = "local"
    output_truncated: bool = False

    @classmethod
    def from_result(cls, result: Any) -> "CommandOutcome":
        """Build an outcome from a runner ``CommandResult``-shaped object."""
        return cls(
            exit_code=result.exit_code,
            timed_out=result.timed_out,
            stdout=result.stdout,
            stderr=result.stderr,
            duration_ms=result.duration_ms,
            mode=result.mode,
            output_truncated=result.output_truncated,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_ms": self.duration_ms,
            "mode": self.mode,
            "output_truncated": self.output_truncated,
        }


@dataclass(frozen=True)
class GateCheck:
    """One required condition in the verification gate."""

    name: str
    passed: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "passed": self.passed, "detail": self.detail}


@dataclass(frozen=True)
class GateDecision:
    """The strict outcome of comparing baseline and patched command runs."""

    state: FindingState
    confirmed: bool
    verified: bool
    checks: tuple[GateCheck, ...]
    reasons: tuple[str, ...]

    @property
    def failed_checks(self) -> tuple[GateCheck, ...]:
        return tuple(check for check in self.checks if not check.passed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "confirmed": self.confirmed,
            "verified": self.verified,
            "checks": [check.to_dict() for check in self.checks],
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class VerificationResult:
    """Full evidence bundle for one candidate finding."""

    candidate: Any
    exploit_test: ExploitTest
    repair: RepairProposal
    baseline_exploit: CommandOutcome
    baseline_regression: CommandOutcome
    patched_exploit: CommandOutcome
    patched_regression: CommandOutcome
    decision: GateDecision

    def to_dict(self) -> dict[str, Any]:
        candidate = self.candidate
        candidate_data = candidate.to_dict() if hasattr(candidate, "to_dict") else {}
        return {
            "candidate": candidate_data,
            "exploit_test": self.exploit_test.to_dict(),
            "repair": self.repair.to_dict(),
            "baseline_exploit": self.baseline_exploit.to_dict(),
            "baseline_regression": self.baseline_regression.to_dict(),
            "patched_exploit": self.patched_exploit.to_dict(),
            "patched_regression": self.patched_regression.to_dict(),
            "decision": self.decision.to_dict(),
        }
