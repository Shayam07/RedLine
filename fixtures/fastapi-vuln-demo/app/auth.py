"""Demo bearer-token authentication."""

from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException
from sqlalchemy import text
from sqlalchemy.orm import Session

from .database import get_db


@dataclass(frozen=True)
class User:
    id: int
    email: str
    role: str


def current_user(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    """Resolve the caller from a demo bearer token."""
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="Missing bearer token")

    row = (
        db.execute(
            text(
                "SELECT id, email, role FROM users "
                "WHERE token = :token AND active = 1"
            ),
            {"token": token},
        )
        .mappings()
        .first()
    )
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid or inactive token")
    return User(id=row["id"], email=row["email"], role=row["role"])


def require_admin(user: User = Depends(current_user)) -> User:
    """Allow only administrators."""
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required")
    return user
