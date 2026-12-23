"""In-memory SQLite database and demo seed data."""

from collections.abc import Iterator

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

engine = create_engine(
    "sqlite+pysqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        email TEXT NOT NULL,
        role TEXT NOT NULL,
        token TEXT NOT NULL UNIQUE,
        active INTEGER NOT NULL DEFAULT 1
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS invoices (
        id INTEGER PRIMARY KEY,
        owner_id INTEGER NOT NULL,
        vendor TEXT NOT NULL,
        amount_cents INTEGER NOT NULL,
        status TEXT NOT NULL,
        memo TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS projects (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        owner_id INTEGER NOT NULL,
        classification TEXT NOT NULL,
        summary TEXT NOT NULL
    )
    """,
)

_SEED = (
    "INSERT OR IGNORE INTO users (id, email, role, token, active) VALUES "
    "(1, 'alice@example.test', 'user', 'demo-token-alice', 1), "
    "(2, 'bob@example.test', 'user', 'demo-token-bob', 1), "
    "(3, 'admin@example.test', 'admin', 'demo-token-admin', 1)",
    "INSERT OR IGNORE INTO invoices (id, owner_id, vendor, amount_cents, status, memo) VALUES "
    "(101, 1, 'Acme Cloud', 1250000, 'open', 'Q1 hosting'), "
    "(102, 1, 'Contoso Analytics', 420000, 'paid', 'Annual license'), "
    "(201, 2, 'Northwind Payroll', 890000, 'open', 'Confidential payroll'), "
    "(202, 2, 'Globex Legal', 310000, 'open', 'Retainer')",
    "INSERT OR IGNORE INTO projects (id, name, owner_id, classification, summary) VALUES "
    "(1, 'Public Launch', 1, 'public', 'Redline Codeathon 2027 demo'), "
    "(2, 'Project Nightfall', 2, 'restricted', 'M&A target: Helios Labs'), "
    "(3, 'Payroll Modernisation', 2, 'restricted', 'Finance migration plan')",
)


def init_db() -> None:
    """Create the tables and seed demo data. Safe to call more than once."""
    with engine.begin() as conn:
        for statement in _SCHEMA:
            conn.execute(text(statement))
        for statement in _SEED:
            conn.execute(text(statement))


def reset_db() -> None:
    """Drop all tables and recreate the demo data."""
    with engine.begin() as conn:
        for table in ("projects", "invoices", "users"):
            conn.execute(text(f"DROP TABLE IF EXISTS {table}"))
    init_db()


def get_db() -> Iterator[Session]:
    """FastAPI dependency that yields one database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
