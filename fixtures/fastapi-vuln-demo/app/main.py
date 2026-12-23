"""Intentionally vulnerable FastAPI demo application."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session

from .auth import User, current_user, require_admin
from .database import get_db, init_db


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    init_db()
    yield


app = FastAPI(
    title="Redline FastAPI Vulnerable Demo",
    version="1.0.0",
    description="Intentionally vulnerable target for Redline exploit triage.",
    lifespan=lifespan,
)


class InvoiceOut(BaseModel):
    id: int
    owner_id: int
    vendor: str
    amount_cents: int
    status: str
    memo: str | None = None


class ProjectOut(BaseModel):
    id: int
    name: str
    owner_id: int
    classification: str
    summary: str


class DeactivateOut(BaseModel):
    deactivated: int
    active: bool


# ---------------------------------------------------------------------------
# Clean negative controls
# ---------------------------------------------------------------------------


@app.get("/api/health", tags=["negatives"])
def health() -> dict[str, str]:
    """Public health check. It exposes no user data and needs no auth."""
    return {"status": "ok", "service": "fastapi-vuln-demo"}


@app.get("/api/invoices", response_model=list[InvoiceOut], tags=["negatives"])
def list_my_invoices(
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> list[InvoiceOut]:
    """Clean control: authenticated and always filtered by the caller."""
    rows = (
        db.execute(
            text(
                "SELECT id, owner_id, vendor, amount_cents, status, memo "
                "FROM invoices WHERE owner_id = :owner_id ORDER BY id"
            ),
            {"owner_id": user.id},
        )
        .mappings()
        .all()
    )
    return [InvoiceOut(**row) for row in rows]


@app.get("/api/profile", tags=["negatives"])
def my_profile(
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Clean control: a user can read only their own profile."""
    row = (
        db.execute(
            text("SELECT id, email, role FROM users WHERE id = :user_id"),
            {"user_id": user.id},
        )
        .mappings()
        .one()
    )
    return {"id": row["id"], "email": row["email"], "role": row["role"]}


# ---------------------------------------------------------------------------
# Deliberate vulnerabilities
# ---------------------------------------------------------------------------


@app.get(
    "/api/invoices/{invoice_id}",
    response_model=InvoiceOut,
    tags=["vulnerable"],
)
def get_invoice(
    invoice_id: int,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> InvoiceOut:
    """VULN: BOLA/IDOR. Authenticated, but ownership is never checked."""
    row = (
        db.execute(
            text(
                "SELECT id, owner_id, vendor, amount_cents, status, memo "
                "FROM invoices WHERE id = :invoice_id"
            ),
            {"invoice_id": invoice_id},
        )
        .mappings()
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Invoice not found")
    return InvoiceOut(**row)


@app.post(
    "/api/admin/users/{user_id}/deactivate",
    response_model=DeactivateOut,
    tags=["vulnerable"],
)
def deactivate_user(
    user_id: int,
    db: Session = Depends(get_db),
) -> DeactivateOut:
    """VULN: missing authentication and authorization."""
    existing = (
        db.execute(
            text("SELECT id FROM users WHERE id = :user_id"),
            {"user_id": user_id},
        )
        .mappings()
        .first()
    )
    if existing is None:
        raise HTTPException(status_code=404, detail="User not found")

    db.execute(
        text("UPDATE users SET active = 0 WHERE id = :user_id"),
        {"user_id": user_id},
    )
    db.commit()
    return DeactivateOut(deactivated=user_id, active=False)


@app.get(
    "/api/projects/search",
    response_model=list[ProjectOut],
    tags=["vulnerable"],
)
def search_projects(
    q: str = Query(default="", max_length=128),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> list[ProjectOut]:
    """VULN: SQL injection. User input becomes SQL syntax."""
    query = f"SELECT id, name, owner_id, classification, summary FROM projects WHERE name LIKE '%{q}%'"
    rows = db.execute(text(query)).mappings().all()
    return [ProjectOut(**row) for row in rows]
