"""Server-Sent Events stream for persisted and live run logs."""

from __future__ import annotations

import json
import queue
import time
from collections.abc import Iterator
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from .events import LogBroker
from .models import Run, RunLog
from .orchestrator import TERMINAL_RUN_STATUSES
from .presenters import log_to_event


def format_sse(event: dict[str, Any]) -> str:
    """Format one log event as an SSE frame."""
    data = json.dumps(event, ensure_ascii=False, default=str)
    return (
        f"id: {event['id']}\n"
        f"event: {event['event']}\n"
        f"data: {data}\n\n"
    )


def _load_logs(
    session_factory: sessionmaker[Session],
    run_id: str,
    after_id: int,
) -> tuple[str | None, list[RunLog]]:
    with session_factory() as db:
        run = db.get(Run, run_id)
        if run is None:
            return None, []
        logs = list(
            db.scalars(
                select(RunLog)
                .where(RunLog.run_id == run_id, RunLog.id > after_id)
                .order_by(RunLog.id)
            ).all()
        )
        return run.status, logs


def iter_run_events(
    run_id: str,
    session_factory: sessionmaker[Session],
    broker: LogBroker,
    heartbeat_s: float = 15.0,
) -> Iterator[str]:
    """Replay saved logs, then stream new logs until the run is terminal."""
    subscriber = broker.subscribe(run_id)
    last_id = 0
    last_sent_at = time.monotonic()
    try:
        status, logs = _load_logs(session_factory, run_id, after_id=0)
        if status is None:
            return
        for log in logs:
            event = log_to_event(log)
            last_id = event["id"]
            yield format_sse(event)
            last_sent_at = time.monotonic()
        if status in TERMINAL_RUN_STATUSES:
            return

        while True:
            try:
                event = subscriber.get(timeout=1.0)
            except queue.Empty:
                status, logs = _load_logs(session_factory, run_id, after_id=last_id)
                for log in logs:
                    saved = log_to_event(log)
                    if saved["id"] <= last_id:
                        continue
                    last_id = saved["id"]
                    yield format_sse(saved)
                    last_sent_at = time.monotonic()
                if status in TERMINAL_RUN_STATUSES:
                    return
                if time.monotonic() - last_sent_at >= heartbeat_s:
                    yield ": keep-alive\n\n"
                    last_sent_at = time.monotonic()
            else:
                if event["id"] <= last_id:
                    continue
                last_id = event["id"]
                yield format_sse(event)
                last_sent_at = time.monotonic()
                if event["event"] in ("run.completed", "run.failed"):
                    return
    finally:
        broker.unsubscribe(run_id, subscriber)
