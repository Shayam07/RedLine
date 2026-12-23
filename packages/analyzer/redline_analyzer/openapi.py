"""Read optional OpenAPI metadata for route enrichment."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def load_openapi(target_dir: Path) -> dict[tuple[str, str], dict[str, Any]]:
    """Return OpenAPI operation metadata keyed by (METHOD, path).

    The file is optional. Invalid JSON is ignored so that AST analysis can
    still continue.
    """
    spec_path = Path(target_dir) / "openapi.json"
    if not spec_path.is_file():
        return {}

    try:
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}

    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return {}

    operations: dict[tuple[str, str], dict[str, Any]] = {}
    for path, path_item in spec["paths"].items():
        if not isinstance(path, str) or not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if not isinstance(method, str) or method.lower() not in HTTP_METHODS:
                continue
            if not isinstance(operation, dict):
                continue
            tags = operation.get("tags")
            operations[(method.upper(), path)] = {
                "operation_id": str(operation.get("operationId") or ""),
                "summary": str(operation.get("summary") or ""),
                "tags": [str(tag) for tag in tags] if isinstance(tags, list) else [],
                "security": operation.get("security"),
            }
    return operations
