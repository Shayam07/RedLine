"""FastAPI application factory for the Redline control plane."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI

from . import models  # noqa: F401 - register ORM tables on Base.metadata
from .config import Settings
from .database import Base, create_db_engine, create_session_factory
from .events import LogBroker
from .orchestrator import RunOrchestrator
from .routes import router


def create_app(
    settings: Settings | None = None,
    *,
    verifier: Callable[..., Any] | None = None,
    broker: LogBroker | None = None,
) -> FastAPI:
    """Build an isolated API application with its own database and workers."""
    active_settings = settings or Settings.from_env()
    engine = create_db_engine(active_settings.database_url)
    session_factory = create_session_factory(engine)
    active_broker = broker or LogBroker()
    orchestrator = RunOrchestrator(
        session_factory,
        active_broker,
        active_settings,
        verifier=verifier,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        Base.metadata.create_all(bind=engine)
        yield
        orchestrator.shutdown()
        engine.dispose()

    app = FastAPI(
        title="Redline API",
        description="Control plane for Redline autonomous API security triage.",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.settings = active_settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.broker = active_broker
    app.state.orchestrator = orchestrator
    app.include_router(router)
    return app


app = create_app()
