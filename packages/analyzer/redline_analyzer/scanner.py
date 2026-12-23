"""Top-level deterministic scan for a target directory."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from .ast_mapper import extract_routes
from .models import AnalysisResult, CandidateFinding, Endpoint
from .openapi import load_openapi


def analyze_target(target_dir: str | Path) -> AnalysisResult:
    """Analyze a target snapshot and return endpoints plus candidate findings.

    Candidate findings are hypotheses only. This function does not reproduce
    or confirm a vulnerability.
    """
    root = Path(target_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Target directory does not exist: {root}")

    routes = extract_routes(root)
    operations = load_openapi(root)

    endpoints: list[Endpoint] = []
    candidates: list[CandidateFinding] = []

    for route in routes:
        spec = operations.get((route.method, route.path), {})
        endpoint = route.to_endpoint()
        endpoint = replace(
            endpoint,
            operation_id=str(spec.get("operation_id") or route.function_name),
            summary=str(spec.get("summary") or ""),
            # Rebuild the risk flags from the route candidates so the endpoint
            # and finding lists cannot disagree.
            risk="high" if route.candidates else "clean",
            finding_keys=tuple(candidate.key for candidate in route.candidates),
        )
        endpoints.append(endpoint)
        candidates.extend(route.candidates)

    return AnalysisResult(endpoints=tuple(endpoints), candidates=tuple(candidates))
