"""REST and SSE routes for the Redline control plane."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import select

from .config import Settings
from .dependencies import DbSession
from .models import Finding, FindingEvidence, Run, utcnow
from .presenters import evidence_to_dict, finding_to_dict, run_to_dict
from .schemas import (
    EvidenceResponse,
    FindingsResponse,
    ReverifyResponse,
    RunCreate,
    RunRead,
)
from .sse import iter_run_events

router = APIRouter(prefix="/api")


def _resolve_target(raw: str | None, settings: Settings) -> Path:
    if raw is None or not raw.strip():
        target = settings.default_target
    else:
        path = Path(raw.strip()).expanduser()
        if not path.is_absolute():
            path = settings.workspace_root / path
        target = path
    target = target.resolve()
    if not target.is_dir():
        raise HTTPException(
            status_code=400,
            detail=f"Target directory does not exist: {target}",
        )
    return target


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "redline-api"}


@router.post("/runs", response_model=RunRead, status_code=202)
def create_run(payload: RunCreate, request: Request, db: DbSession) -> dict:
    settings: Settings = request.app.state.settings
    orchestrator = request.app.state.orchestrator
    target = _resolve_target(payload.target_path, settings)

    run = Run(
        target_path=str(target),
        runner_mode=settings.runner_mode,
        status="queued",
    )
    db.add(run)
    db.commit()
    db.refresh(run)

    try:
        orchestrator.submit_run(run.id)
    except Exception as exc:  # noqa: BLE001
        run.status = "failed"
        run.error = f"Could not start run: {exc.__class__.__name__}"
        run.finished_at = utcnow()
        db.commit()
        raise HTTPException(status_code=503, detail="Could not start run.") from exc

    return run_to_dict(run)


@router.get("/runs/{run_id}", response_model=RunRead)
def get_run(run_id: str, db: DbSession) -> dict:
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    return run_to_dict(run)


@router.get("/runs/{run_id}/findings", response_model=FindingsResponse)
def get_run_findings(run_id: str, db: DbSession) -> dict:
    if db.get(Run, run_id) is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    findings = list(
        db.scalars(
            select(Finding)
            .where(Finding.run_id == run_id)
            .order_by(Finding.created_at, Finding.rule_id)
        ).all()
    )
    return {
        "run_id": run_id,
        "total": len(findings),
        "findings": [finding_to_dict(finding) for finding in findings],
    }


@router.get("/findings/{finding_id}/evidence", response_model=EvidenceResponse)
def get_finding_evidence(finding_id: str, db: DbSession) -> dict:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    rows = list(
        db.scalars(
            select(FindingEvidence)
            .where(FindingEvidence.finding_id == finding_id)
            .order_by(FindingEvidence.attempt)
        ).all()
    )
    attempts = [evidence_to_dict(row) for row in rows]
    return {
        "finding_id": finding.id,
        "run_id": finding.run_id,
        "finding_key": finding.finding_key,
        "rule_id": finding.rule_id,
        "state": finding.state,
        "verified": finding.state == "VERIFIED",
        "latest": attempts[-1] if attempts else None,
        "attempts": attempts,
    }


@router.post(
    "/findings/{finding_id}/reverify", response_model=ReverifyResponse, status_code=202
)
def reverify_finding(finding_id: str, request: Request, db: DbSession) -> dict:
    orchestrator = request.app.state.orchestrator
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    run = db.get(Run, finding.run_id)
    if run is None or run.status != "completed":
        raise HTTPException(
            status_code=409,
            detail="A finding can be reverified after its run completes.",
        )
    if not orchestrator.try_begin_reverify(finding.id):
        raise HTTPException(
            status_code=409,
            detail="Reverification is already running for this finding.",
        )
    try:
        orchestrator.submit_reverify(finding.id)
    except Exception as exc:  # noqa: BLE001
        orchestrator.release_reverify(finding.id)
        raise HTTPException(
            status_code=503, detail="Could not schedule reverification."
        ) from exc

    return {
        "finding_id": finding.id,
        "run_id": finding.run_id,
        "status": "queued",
        "state": finding.state,
        "message": "Reverification queued.",
    }


@router.get("/runs/{run_id}/logs")
def stream_run_logs(run_id: str, request: Request, db: DbSession) -> StreamingResponse:
    if db.get(Run, run_id) is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    settings: Settings = request.app.state.settings
    session_factory = request.app.state.session_factory
    broker = request.app.state.broker
    return StreamingResponse(
        iter_run_events(
            run_id,
            session_factory,
            broker,
            heartbeat_s=settings.sse_heartbeat_s,
        ),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )
