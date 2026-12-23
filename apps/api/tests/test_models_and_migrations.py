from __future__ import annotations

import subprocess
import sys

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from redline_api.config import normalize_database_url
from redline_api.database import Base, create_db_engine
from redline_api.models import Finding, Run
from conftest import API_DIR, ROOT


EXPECTED_TABLES = {
    "runs",
    "run_endpoints",
    "findings",
    "finding_evidence",
    "run_logs",
}


def _run_alembic(database_url: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "-c",
            str(API_DIR / "alembic.ini"),
            "-x",
            f"database_url={database_url}",
            *args,
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def test_postgresql_urls_are_normalized_to_psycopg():
    assert (
        normalize_database_url("postgres://user:pass@localhost/redline")
        == "postgresql+psycopg://user:pass@localhost/redline"
    )
    assert (
        normalize_database_url("postgresql://user:pass@localhost/redline")
        == "postgresql+psycopg://user:pass@localhost/redline"
    )
    assert normalize_database_url("sqlite:///demo.db") == "sqlite:///demo.db"


def test_finding_state_check_constraint_rejects_unknown_state(tmp_path):
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'state.db').as_posix()}")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as db:
            run = Run(target_path="/tmp/target")
            db.add(run)
            db.commit()
            run_id = run.id
            db.add(
                Finding(
                    run_id=run_id,
                    finding_key="REDLINE-TEST:GET:/api/test",
                    rule_id="REDLINE-TEST",
                    category="test",
                    title="Bad state",
                    severity="low",
                    method="GET",
                    path="/api/test",
                    function_name="test_route",
                    file_path="app/main.py",
                    line=1,
                    description="",
                    remediation="",
                    confidence="high",
                    state="BOGUS",
                )
            )
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()

            # Sanity check: a valid state is accepted.
            db.add(
                Finding(
                    run_id=run_id,
                    finding_key="REDLINE-TEST:GET:/api/test",
                    rule_id="REDLINE-TEST",
                    category="test",
                    title="Good state",
                    severity="low",
                    method="GET",
                    path="/api/test",
                    function_name="test_route",
                    file_path="app/main.py",
                    line=1,
                    description="",
                    remediation="",
                    confidence="high",
                    state="HYPOTHESIZED",
                )
            )
            db.commit()
    finally:
        engine.dispose()


def test_alembic_upgrade_and_downgrade_on_sqlite(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'migrated.db').as_posix()}"

    upgrade = _run_alembic(database_url, "upgrade", "head")
    assert upgrade.returncode == 0, upgrade.stderr

    engine = create_engine(database_url)
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        assert EXPECTED_TABLES <= tables
        assert "alembic_version" in tables

        run_columns = {column["name"] for column in inspector.get_columns("runs")}
        assert {"id", "target_path", "status", "verified_count"} <= run_columns
        finding_columns = {
            column["name"] for column in inspector.get_columns("findings")
        }
        assert {"state", "finding_key", "metadata", "run_id"} <= finding_columns
        evidence_columns = {
            column["name"] for column in inspector.get_columns("finding_evidence")
        }
        assert {
            "artifact_captured",
            "exploit_test",
            "repair",
            "gate",
        } <= evidence_columns
        with engine.connect() as connection:
            version = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert version == "0001_initial"
    finally:
        engine.dispose()

    downgrade = _run_alembic(database_url, "downgrade", "base")
    assert downgrade.returncode == 0, downgrade.stderr
    engine = create_engine(database_url)
    try:
        tables = set(inspect(engine).get_table_names())
        assert not (EXPECTED_TABLES & tables)
    finally:
        engine.dispose()


def test_alembic_migration_compiles_for_postgresql_offline():
    database_url = "postgresql+psycopg://redline:redline@localhost/redline"
    result = _run_alembic(database_url, "upgrade", "head", "--sql")
    assert result.returncode == 0, result.stderr
    sql = result.stdout

    for table in EXPECTED_TABLES:
        assert f"CREATE TABLE {table}" in sql
    assert "JSONB" in sql
    assert "CURRENT_TIMESTAMP" in sql
    assert "ck_findings_state" in sql
    assert "uq_evidence_attempt" in sql
    assert "ON DELETE CASCADE" in sql
    assert "DROP TABLE" not in sql
