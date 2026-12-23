import pytest
from fastapi.testclient import TestClient

from app.database import reset_db
from app.main import app

ALICE_TOKEN = "demo-token-alice"
ADMIN_TOKEN = "demo-token-admin"


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def client():
    reset_db()
    with TestClient(app) as test_client:
        yield test_client
    reset_db()
