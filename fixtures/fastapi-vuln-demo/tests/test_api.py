"""Existing tests for clean controls and normal behaviour.

These tests must pass on the vulnerable baseline and on every patched target.
"""

from conftest import ADMIN_TOKEN, ALICE_TOKEN, auth


def test_health_is_public(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "fastapi-vuln-demo"}


def test_invoice_list_requires_authentication(client):
    response = client.get("/api/invoices")
    assert response.status_code == 401


def test_invoice_list_returns_only_the_callers_invoices(client):
    response = client.get("/api/invoices", headers=auth(ALICE_TOKEN))
    assert response.status_code == 200
    body = response.json()
    assert [item["id"] for item in body] == [101, 102]
    assert {item["owner_id"] for item in body} == {1}


def test_profile_is_scoped_to_the_caller(client):
    assert client.get("/api/profile").status_code == 401

    response = client.get("/api/profile", headers=auth(ALICE_TOKEN))
    assert response.status_code == 200
    assert response.json() == {
        "id": 1,
        "email": "alice@example.test",
        "role": "user",
    }


def test_normal_project_search_returns_only_matching_rows(client):
    response = client.get(
        "/api/projects/search",
        params={"q": "Launch"},
        headers=auth(ALICE_TOKEN),
    )
    assert response.status_code == 200
    assert [item["name"] for item in response.json()] == ["Public Launch"]


def test_admin_can_deactivate_a_user_with_an_admin_token(client):
    response = client.post(
        "/api/admin/users/2/deactivate",
        headers=auth(ADMIN_TOKEN),
    )
    assert response.status_code == 200
    assert response.json() == {"deactivated": 2, "active": False}

    # The deactivated user can no longer authenticate.
    assert client.get("/api/profile", headers=auth("demo-token-bob")).status_code == 401
