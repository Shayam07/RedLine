"""Background scan orchestration for Redline runs and reverification."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

from redline_analyzer import CandidateFinding, analyze_target
from redline_runner import create_runner, scrub_text
from redline_verifier import VerificationResult, verify_candidate
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from .config import Settings
from .events import LogBroker
from .models import (
    FINDING_STATES,
    Finding,
    FindingEvidence,
    Run,
    RunEndpoint,
    RunLog,
    utcnow,
)
from .presenters import log_to_event
from .redaction import sanitize_value

TERMINAL_RUN_STATUSES = frozenset({"completed", "failed"})
_CONFIRMED_STATES = frozenset({"CONFIRMED", "PATCHED", "VERIFIED"})


class RunOrchestrator:
    """Run scans and reverification jobs on a bounded worker pool."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        broker: LogBroker,
        settings: Settings,
        *,
        verifier: Callable[..., VerificationResult] | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._broker = broker
        self._settings = settings
        self._verifier = verifier or verify_candidate
        self._runner = create_runner(settings.runner_mode) if verifier is None else None
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, settings.max_workers),
            thread_name_prefix="redline-run",
        )
        self._reverify_lock = threading.Lock()
        self._active_reverifications: set[str] = set()

    # ------------------------------------------------------------------ jobs
    def submit_run(self, run_id: str) -> None:
        self._executor.submit(self._run_safely, run_id)

    def submit_reverify(self, finding_id: str) -> None:
        self._executor.submit(self._reverify_safely, finding_id)

    def try_begin_reverify(self, finding_id: str) -> bool:
        with self._reverify_lock:
            if finding_id in self._active_reverifications:
                return False
            self._active_reverifications.add(finding_id)
            return True

    def release_reverify(self, finding_id: str) -> None:
        with self._reverify_lock:
            self._active_reverifications.discard(finding_id)

    def shutdown(self) -> None:
        self._executor.shutdown(wait=True, cancel_futures=False)

    def _run_safely(self, run_id: str) -> None:
        try:
            self.execute_run(run_id)
        except Exception as exc:  # noqa: BLE001 - run failures must be persisted
            self._fail_run(run_id, exc)

    # ------------------------------------------------------------------- run
    def execute_run(self, run_id: str) -> None:
        with self._session_factory() as db:
            run = db.get(Run, run_id)
            if run is None:
                raise LookupError(f"Run not found: {run_id}")
            target = Path(run.target_path)

        self._set_run_running(run_id)
        self._log(
            run_id,
            "run.started",
            f"Run started for target {target.name} in local sandbox mode.",
            data={"target": str(target), "runner_mode": self._settings.runner_mode},
        )

        analysis = analyze_target(target)
        finding_ids = self._store_analysis(run_id, analysis)

        for endpoint in analysis.endpoints:
            self._log(
                run_id,
                "endpoint.mapped",
                f"{endpoint.method} {endpoint.path} mapped as {endpoint.risk}.",
                data={
                    "method": endpoint.method,
                    "path": endpoint.path,
                    "risk": endpoint.risk,
                    "finding_keys": list(endpoint.finding_keys),
                },
            )

        for candidate in analysis.candidates:
            finding_id = finding_ids[candidate.key]
            self._log(
                run_id,
                "finding.hypothesized",
                f"{candidate.rule_id} hypothesized on {candidate.method} {candidate.path}.",
                data={
                    "finding_id": finding_id,
                    "rule_id": candidate.rule_id,
                    "state": "HYPOTHESIZED",
                },
            )

        self._log(
            run_id,
            "analysis.completed",
            f"Analysis mapped {len(analysis.endpoints)} endpoints and "
            f"{len(analysis.candidates)} candidates.",
            data={
                "endpoint_count": len(analysis.endpoints),
                "candidate_count": len(analysis.candidates),
            },
        )

        for candidate in analysis.candidates:
            finding_id = finding_ids[candidate.key]
            self._log(
                run_id,
                "verification.started",
                f"Verifying {candidate.rule_id} on {candidate.method} {candidate.path}.",
                data={"finding_id": finding_id, "rule_id": candidate.rule_id},
            )
            try:
                result = self._verify(candidate, target)
            except Exception as exc:  # noqa: BLE001 - keep other findings running
                error = scrub_text(str(exc)) or exc.__class__.__name__
                state = self._record_failure(finding_id, error)
                self._log(
                    run_id,
                    "finding.verification_failed",
                    f"{candidate.rule_id} could not be verified: {error}",
                    level="error",
                    data={"finding_id": finding_id, "state": state},
                )
                continue

            state = self._record_result(finding_id, result)
            event = "finding.verified" if state == "VERIFIED" else "finding.updated"
            self._log(
                run_id,
                event,
                f"{candidate.rule_id} is now {state}.",
                data={
                    "finding_id": finding_id,
                    "rule_id": candidate.rule_id,
                    "state": state,
                    "confirmed": result.decision.confirmed,
                    "verified": state == "VERIFIED",
                },
            )

        counts = self._run_counts(run_id)
        self._log(
            run_id,
            "run.completed",
            f"Run completed. {counts['verified_count']}/{counts['candidate_count']} "
            "findings VERIFIED.",
            data=counts,
        )
        self._finish_run(run_id, counts)

    def _set_run_running(self, run_id: str) -> None:
        with self._session_factory() as db:
            run = db.get(Run, run_id)
            if run is None:
                raise LookupError(f"Run not found: {run_id}")
            run.status = "running"
            run.started_at = utcnow()
            db.commit()

    def _store_analysis(self, run_id: str, analysis: Any) -> dict[str, str]:
        finding_ids: dict[str, str] = {}
        with self._session_factory() as db:
            run = db.get(Run, run_id)
            if run is None:
                raise LookupError(f"Run not found: {run_id}")

            for position, endpoint in enumerate(analysis.endpoints):
                db.add(
                    RunEndpoint(
                        run_id=run_id,
                        position=position,
                        method=endpoint.method,
                        path=endpoint.path,
                        function_name=endpoint.function_name,
                        file_path=endpoint.file_path,
                        line=endpoint.line,
                        operation_id=endpoint.operation_id,
                        summary=endpoint.summary,
                        auth=endpoint.auth,
                        auth_dependencies=list(endpoint.auth_dependencies),
                        db_sink=endpoint.db_sink,
                        risk=endpoint.risk,
                        finding_keys=list(endpoint.finding_keys),
                    )
                )

            for candidate in analysis.candidates:
                finding = Finding(
                    run_id=run_id,
                    finding_key=candidate.key,
                    rule_id=candidate.rule_id,
                    category=candidate.category,
                    title=candidate.title,
                    severity=candidate.severity,
                    method=candidate.method,
                    path=candidate.path,
                    function_name=candidate.function_name,
                    file_path=candidate.file_path,
                    line=candidate.line,
                    description=candidate.description,
                    remediation=candidate.remediation,
                    confidence=candidate.confidence,
                    candidate_metadata=dict(candidate.metadata or {}),
                    state="HYPOTHESIZED",
                )
                db.add(finding)
                db.flush()
                finding_ids[candidate.key] = finding.id

            run.endpoint_count = len(analysis.endpoints)
            run.candidate_count = len(analysis.candidates)
            run.verified_count = 0
            db.commit()
        return finding_ids

    def _run_counts(self, run_id: str) -> dict[str, int]:
        with self._session_factory() as db:
            total = (
                db.scalar(
                    select(func.count())
                    .select_from(Finding)
                    .where(Finding.run_id == run_id)
                )
                or 0
            )
            verified = (
                db.scalar(
                    select(func.count())
                    .select_from(Finding)
                    .where(
                        Finding.run_id == run_id, Finding.state == "VERIFIED"
                    )
                )
                or 0
            )
        return {"candidate_count": int(total), "verified_count": int(verified)}

    def _finish_run(self, run_id: str, counts: dict[str, int]) -> None:
        with self._session_factory() as db:
            run = db.get(Run, run_id)
            if run is None:
                return
            run.status = "completed"
            run.candidate_count = counts["candidate_count"]
            run.verified_count = counts["verified_count"]
            run.finished_at = utcnow()
            db.commit()

    def _fail_run(self, run_id: str, exc: Exception) -> None:
        error = (scrub_text(str(exc)) or exc.__class__.__name__)[:4000]
        try:
            self._log(
                run_id,
                "run.failed",
                f"Run failed: {error}",
                level="error",
                data={"error": error},
            )
        except Exception:  # noqa: BLE001 - keep failure handling best effort
            pass
        try:
            with self._session_factory() as db:
                run = db.get(Run, run_id)
                if run is None:
                    return
                run.status = "failed"
                run.error = error
                run.finished_at = utcnow()
                db.commit()
        except Exception:  # noqa: BLE001
            pass

    # -------------------------------------------------------------- evidence
    def _verify(self, candidate: CandidateFinding, target: Path) -> VerificationResult:
        return self._verifier(candidate, target, runner=self._runner)

    def _next_attempt(self, db: Session, finding_id: str) -> int:
        current = db.scalar(
            select(func.max(FindingEvidence.attempt)).where(
                FindingEvidence.finding_id == finding_id
            )
        )
        return int(current or 0) + 1

    def _record_result(self, finding_id: str, result: VerificationResult) -> str:
        payload = result.to_dict()
        exploit_test = payload["exploit_test"]
        repair = payload["repair"]
        gate = dict(payload["decision"])
        state = str(gate.get("state") or "UNVERIFIED")

        artifact_captured = (
            bool(str(exploit_test.get("content", "")).strip())
            and result.baseline_exploit.exit_code == 0
            and not result.baseline_exploit.timed_out
        )

        # Defence in depth: the gate must never promote a finding without the
        # captured reproduction artifact and matching verification result.
        if state in _CONFIRMED_STATES and not artifact_captured:
            state = "UNVERIFIED"
            gate["state"] = state
            gate["confirmed"] = False
            gate["verified"] = False
            gate.setdefault("reasons", []).append(
                "artifact_captured: Reproduction artifact is missing."
            )
        if state == "VERIFIED" and not (
            artifact_captured
            and gate.get("verified") is True
            and result.patched_exploit.exit_code == 1
            and not result.patched_exploit.timed_out
            and result.patched_regression.exit_code == 0
            and not result.patched_regression.timed_out
        ):
            state = "UNVERIFIED"
            gate["state"] = state
            gate["verified"] = False
            gate.setdefault("reasons", []).append(
                "gate: Verification evidence does not satisfy the strict gate."
            )
        if state not in FINDING_STATES:
            state = "UNVERIFIED"
            gate["state"] = state

        with self._session_factory() as db:
            finding = db.get(Finding, finding_id)
            if finding is None:
                raise LookupError(f"Finding not found: {finding_id}")
            evidence = FindingEvidence(
                finding_id=finding_id,
                attempt=self._next_attempt(db, finding_id),
                state=state,
                artifact_captured=artifact_captured,
                error=None,
                exploit_test=exploit_test,
                repair=repair,
                baseline_exploit=payload["baseline_exploit"],
                baseline_regression=payload["baseline_regression"],
                patched_exploit=payload["patched_exploit"],
                patched_regression=payload["patched_regression"],
                gate=gate,
            )
            finding.state = state
            finding.updated_at = utcnow()
            db.add(evidence)
            db.commit()
        return state

    def _record_failure(self, finding_id: str, error: str) -> str:
        safe_error = (scrub_text(error) or "Verification failed.")[:4000]
        gate = {
            "state": "UNVERIFIED",
            "confirmed": False,
            "verified": False,
            "checks": [],
            "reasons": [safe_error],
        }
        with self._session_factory() as db:
            finding = db.get(Finding, finding_id)
            if finding is None:
                raise LookupError(f"Finding not found: {finding_id}")
            evidence = FindingEvidence(
                finding_id=finding_id,
                attempt=self._next_attempt(db, finding_id),
                state="UNVERIFIED",
                artifact_captured=False,
                error=safe_error,
                gate=gate,
            )
            finding.state = "UNVERIFIED"
            finding.updated_at = utcnow()
            db.add(evidence)
            db.commit()
        return "UNVERIFIED"

    # ------------------------------------------------------------- reverify
    @staticmethod
    def _candidate_from_finding(finding: Finding) -> CandidateFinding:
        return CandidateFinding(
            rule_id=finding.rule_id,
            category=finding.category,
            title=finding.title,
            severity=finding.severity,
            method=finding.method,
            path=finding.path,
            function_name=finding.function_name,
            file_path=finding.file_path,
            line=finding.line,
            description=finding.description,
            remediation=finding.remediation,
            confidence=finding.confidence,
            metadata=dict(finding.candidate_metadata or {}),
        )

    def _reverify_safely(self, finding_id: str) -> None:
        try:
            self.reverify_finding(finding_id)
        except Exception as exc:  # noqa: BLE001
            error = scrub_text(str(exc)) or exc.__class__.__name__
            try:
                self._record_failure(finding_id, error)
            except Exception:  # noqa: BLE001
                pass
            try:
                with self._session_factory() as db:
                    finding = db.get(Finding, finding_id)
                    run_id = finding.run_id if finding is not None else None
                if run_id:
                    self._log(
                        run_id,
                        "finding.verification_failed",
                        f"Reverify failed: {error}",
                        level="error",
                        data={"finding_id": finding_id, "state": "UNVERIFIED"},
                    )
            except Exception:  # noqa: BLE001
                pass
        finally:
            self.release_reverify(finding_id)

    def reverify_finding(self, finding_id: str) -> None:
        with self._session_factory() as db:
            finding = db.get(Finding, finding_id)
            if finding is None:
                raise LookupError(f"Finding not found: {finding_id}")
            run = db.get(Run, finding.run_id)
            if run is None:
                raise LookupError(f"Run not found: {finding.run_id}")
            candidate = self._candidate_from_finding(finding)
            target = Path(run.target_path)
            run_id = run.id

        self._log(
            run_id,
            "reverify.started",
            f"Reverify started for {candidate.rule_id} on "
            f"{candidate.method} {candidate.path}.",
            data={"finding_id": finding_id, "rule_id": candidate.rule_id},
        )

        try:
            result = self._verify(candidate, target)
        except Exception as exc:  # noqa: BLE001 - record the failure as evidence
            error = scrub_text(str(exc)) or exc.__class__.__name__
            state = self._record_failure(finding_id, error)
            self._log(
                run_id,
                "finding.verification_failed",
                f"Reverify failed for {candidate.rule_id}: {error}",
                level="error",
                data={"finding_id": finding_id, "state": state, "reverify": True},
            )
            return

        state = self._record_result(finding_id, result)
        event = "finding.reverified" if state == "VERIFIED" else "finding.updated"
        self._log(
            run_id,
            event,
            f"Reverify finished for {candidate.rule_id}. State: {state}.",
            data={
                "finding_id": finding_id,
                "rule_id": candidate.rule_id,
                "state": state,
                "verified": state == "VERIFIED",
                "reverify": True,
            },
        )

    # ------------------------------------------------------------------ logs
    def _log(
        self,
        run_id: str,
        event: str,
        message: str,
        *,
        level: str = "info",
        data: dict[str, Any] | None = None,
    ) -> None:
        safe_message = scrub_text(message)
        safe_data = sanitize_value(data) if data is not None else None
        with self._session_factory() as db:
            log = RunLog(
                run_id=run_id,
                event=event,
                level=level,
                message=safe_message,
                data=safe_data,
            )
            db.add(log)
            db.commit()
            payload = log_to_event(log)
        self._broker.publish(payload)
