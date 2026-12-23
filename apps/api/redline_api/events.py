"""In-process fan-out for live SSE log subscribers."""

from __future__ import annotations

import queue
import threading
from collections import defaultdict
from typing import Any


class LogBroker:
    """Publish persisted log events to every active subscriber for a run."""

    def __init__(self) -> None:
        self._subscribers: dict[str, set[queue.Queue[dict[str, Any]]]] = defaultdict(set)
        self._lock = threading.Lock()

    def subscribe(self, run_id: str) -> queue.Queue[dict[str, Any]]:
        subscriber: queue.Queue[dict[str, Any]] = queue.Queue()
        with self._lock:
            self._subscribers[run_id].add(subscriber)
        return subscriber

    def unsubscribe(self, run_id: str, subscriber: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            subscribers = self._subscribers.get(run_id)
            if not subscribers:
                return
            subscribers.discard(subscriber)
            if not subscribers:
                self._subscribers.pop(run_id, None)

    def publish(self, event: dict[str, Any]) -> None:
        run_id = str(event.get("run_id", ""))
        with self._lock:
            subscribers = list(self._subscribers.get(run_id, ()))
        for subscriber in subscribers:
            try:
                subscriber.put_nowait(event)
            except queue.Full:
                # A slow listener must not block a scan. It can reconnect and
                # replay the persisted logs from the SSE endpoint.
                continue
