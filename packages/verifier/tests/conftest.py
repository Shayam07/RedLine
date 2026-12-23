from pathlib import Path

import pytest

from redline_analyzer import analyze_target

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "fixtures" / "fastapi-vuln-demo"


@pytest.fixture(scope="session")
def candidates():
    return analyze_target(FIXTURE).candidates


def candidate_for(candidates, category: str):
    for candidate in candidates:
        if candidate.category == category:
            return candidate
    raise AssertionError(f"No candidate found for category {category!r}")
