# FastAPI Vulnerable Demo

> **Intentionally vulnerable.** Never deploy this application. It exists only as a controlled target for Redline.

This fixture is a small FastAPI service with three deliberate security bugs and three clean negative-control routes. It uses an in-memory SQLite database that is reset by each test.

## Routes

| Method | Route | Classification | Expected finding |
| --- | --- | --- | --- |
| `GET` | `/api/health` | Clean control | None |
| `GET` | `/api/invoices` | Clean control | None |
| `GET` | `/api/profile` | Clean control | None |
| `GET` | `/api/invoices/{invoice_id}` | **Vulnerable** | BOLA/IDOR: authenticated, but ownership is not checked |
| `POST` | `/api/admin/users/{user_id}/deactivate` | **Vulnerable** | Missing authentication and authorization |
| `GET` | `/api/projects/search?q=` | **Vulnerable** | SQL injection through an f-string query |

## Demo identities

These tokens are fake demo values. They are not real secrets.

| User | Role | Token |
| --- | --- | --- |
| Alice | `user` | `demo-token-alice` |
| Bob | `user` | `demo-token-bob` |
| Admin | `admin` | `demo-token-admin` |

Send the token as `Authorization: Bearer <token>`.

## Seed data

- Alice owns invoices `101` and `102`.
- Bob owns invoices `201` and `202`, plus two restricted projects.
- Project `Public Launch` is public. `Project Nightfall` and `Payroll Modernisation` are restricted.

## Run the tests

```bash
python -m pip install -r requirements.txt
python -m pytest -q
```

The tests cover the three clean control routes and normal behaviour that must keep working after a fix.
