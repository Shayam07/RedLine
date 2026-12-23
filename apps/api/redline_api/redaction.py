"""Redaction helpers for persisted logs and error messages."""

from __future__ import annotations

from typing import Any

from redline_runner import scrub_text


def sanitize_value(value: Any) -> Any:
    """Recursively scrub strings before they are saved in a log row."""
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, dict):
        return {str(key): sanitize_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_value(item) for item in value]
    return value
