"""Runtime configuration for the Redline API."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_TARGET = REPO_ROOT / "fixtures" / "fastapi-vuln-demo"


def normalize_database_url(url: str) -> str:
    """Turn common PostgreSQL URLs into SQLAlchemy URLs with the psycopg driver."""
    cleaned = url.strip()
    if cleaned.startswith("postgres://"):
        return "postgresql+psycopg://" + cleaned[len("postgres://") :]
    if cleaned.startswith("postgresql://"):
        return "postgresql+psycopg://" + cleaned[len("postgresql://") :]
    return cleaned


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    """Settings for one API application instance."""

    database_url: str
    workspace_root: Path = REPO_ROOT
    default_target: Path = DEFAULT_TARGET
    runner_mode: str = "local"
    max_workers: int = 2
    sse_heartbeat_s: float = 15.0

    @classmethod
    def from_env(cls) -> "Settings":
        root = Path(
            os.environ.get("REDLINE_WORKSPACE_ROOT") or REPO_ROOT
        ).expanduser().resolve()

        target_raw = os.environ.get("REDLINE_DEFAULT_TARGET")
        if target_raw:
            target = Path(target_raw).expanduser()
            if not target.is_absolute():
                target = root / target
            target = target.resolve()
        else:
            target = root / "fixtures" / "fastapi-vuln-demo"

        database_url = os.environ.get("DATABASE_URL") or os.environ.get(
            "REDLINE_DATABASE_URL"
        )
        if not database_url:
            data_dir = Path(
                os.environ.get("REDLINE_DATA_DIR") or (root / "data")
            ).expanduser()
            data_dir.mkdir(parents=True, exist_ok=True)
            database_url = f"sqlite:///{(data_dir / 'redline.db').as_posix()}"
        database_url = normalize_database_url(database_url)

        if database_url.startswith("sqlite:///"):
            db_path = database_url[len("sqlite:///") :]
            if db_path and db_path != ":memory:":
                path = Path(db_path)
                if not path.is_absolute():
                    path = (Path.cwd() / path).resolve()
                path.parent.mkdir(parents=True, exist_ok=True)

        return cls(
            database_url=database_url,
            workspace_root=root,
            default_target=target,
            runner_mode=(os.environ.get("REDLINE_RUNNER") or "local").strip().lower(),
            max_workers=max(1, _env_int("REDLINE_MAX_WORKERS", 2)),
            sse_heartbeat_s=max(1.0, _env_float("REDLINE_SSE_HEARTBEAT_S", 15.0)),
        )
