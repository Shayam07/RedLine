"""Database models for runs, endpoint maps, findings, evidence, and logs."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    false,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base

JsonType = JSON().with_variant(JSONB(), "postgresql")

FINDING_STATES = (
    "HYPOTHESIZED",
    "CONFIRMED",
    "PATCHED",
    "VERIFIED",
    "UNVERIFIED",
)
RUN_STATUSES = ("queued", "running", "completed", "failed")
_ISSUE_STATES_SQL = ", ".join(f"'{state}'" for state in FINDING_STATES)
_RUN_STATUSES_SQL = ", ".join(f"'{state}'" for state in RUN_STATUSES)


def new_id() -> str:
    return str(uuid4())


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Run(Base):
    __tablename__ = "runs"
    __table_args__ = (
        CheckConstraint(f"status IN ({_RUN_STATUSES_SQL})", name="ck_runs_status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    target_path: Mapped[str] = mapped_column(Text, nullable=False)
    runner_mode: Mapped[str] = mapped_column(
        String(20), nullable=False, default="local", server_default="local"
    )
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="queued", server_default="queued"
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    endpoint_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    candidate_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    verified_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )

    endpoints: Mapped[list["RunEndpoint"]] = relationship(
        back_populates="run",
        cascade="all, delete-orphan",
        order_by="RunEndpoint.position",
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )
    logs: Mapped[list["RunLog"]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )


class RunEndpoint(Base):
    __tablename__ = "run_endpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    function_name: Mapped[str] = mapped_column(String(200), nullable=False)
    file_path: Mapped[str] = mapped_column(String(500), nullable=False)
    line: Mapped[int] = mapped_column(Integer, nullable=False)
    operation_id: Mapped[str] = mapped_column(String(200), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    auth: Mapped[str] = mapped_column(String(50), nullable=False, default="none")
    auth_dependencies: Mapped[list[str]] = mapped_column(
        JsonType, nullable=False, default=list
    )
    db_sink: Mapped[str] = mapped_column(String(100), nullable=False, default="none")
    risk: Mapped[str] = mapped_column(String(20), nullable=False, default="clean")
    finding_keys: Mapped[list[str]] = mapped_column(
        JsonType, nullable=False, default=list
    )

    run: Mapped[Run] = relationship(back_populates="endpoints")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(
            f"state IN ({_ISSUE_STATES_SQL})", name="ck_findings_state"
        ),
        UniqueConstraint("run_id", "finding_key", name="uq_findings_run_key"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_key: Mapped[str] = mapped_column(String(300), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(100), nullable=False)
    category: Mapped[str] = mapped_column(String(50), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    function_name: Mapped[str] = mapped_column(String(200), nullable=False)
    file_path: Mapped[str] = mapped_column(String(500), nullable=False)
    line: Mapped[int] = mapped_column(Integer, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    remediation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    confidence: Mapped[str] = mapped_column(String(20), nullable=False, default="high")
    candidate_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JsonType, nullable=False, default=dict
    )
    state: Mapped[str] = mapped_column(
        String(20), nullable=False, default="HYPOTHESIZED", server_default="HYPOTHESIZED"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=func.now(),
    )

    run: Mapped[Run] = relationship(back_populates="findings")
    evidence: Mapped[list["FindingEvidence"]] = relationship(
        back_populates="finding",
        cascade="all, delete-orphan",
        order_by="FindingEvidence.attempt",
    )


class FindingEvidence(Base):
    __tablename__ = "finding_evidence"
    __table_args__ = (
        CheckConstraint(
            f"state IN ({_ISSUE_STATES_SQL})",
            name="ck_finding_evidence_state",
        ),
        UniqueConstraint("finding_id", "attempt", name="uq_evidence_attempt"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(String(20), nullable=False)
    artifact_captured: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    exploit_test: Mapped[dict[str, Any] | None] = mapped_column(JsonType)
    repair: Mapped[dict[str, Any] | None] = mapped_column(JsonType)
    baseline_exploit: Mapped[dict[str, Any] | None] = mapped_column(JsonType)
    baseline_regression: Mapped[dict[str, Any] | None] = mapped_column(JsonType)
    patched_exploit: Mapped[dict[str, Any] | None] = mapped_column(JsonType)
    patched_regression: Mapped[dict[str, Any] | None] = mapped_column(JsonType)
    gate: Mapped[dict[str, Any] | None] = mapped_column(JsonType)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )

    finding: Mapped[Finding] = relationship(back_populates="evidence")


class RunLog(Base):
    __tablename__ = "run_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event: Mapped[str] = mapped_column(String(80), nullable=False)
    level: Mapped[str] = mapped_column(
        String(20), nullable=False, default="info", server_default="info"
    )
    message: Mapped[str] = mapped_column(Text, nullable=False)
    data: Mapped[dict[str, Any] | None] = mapped_column(JsonType)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )

    run: Mapped[Run] = relationship(back_populates="logs")
