# Redline

Autonomous API security and exploit-triage agent for CODEATHON '27 (AI & Intelligent Automation).

Redline maps API routes, turns candidate weaknesses into runnable exploit tests, builds minimal patches, and marks a finding `VERIFIED` only when a strict evidence gate passes. The full local flow runs with SQLite, FastAPI, and a React dashboard. PostgreSQL, Alembic migrations, and an optional Docker stack are also included.

## Repository layout

```text
redline/
├── AGENTS.md
├── docker-compose.yml
├── apps/
│   ├── api/                 # FastAPI control plane, SQLAlchemy models, Alembic, SSE logs
│   └── web/                 # React + TypeScript + Vite dashboard
├── packages/
│   ├── analyzer/            # OpenAPI + Python AST route/auth/DB sink mapper
│   ├── runner/              # Local and Docker sandbox runners + log scrubber
│   └── verifier/            # Exploit tests, minimal patches, strict gate
├── fixtures/
│   └── fastapi-vuln-demo/   # 3 deliberate bugs + 3 clean control routes
├── docker/                  # Optional Docker sandbox image
└── docs/
    ├── architecture.md
    ├── README.md
    └── previews/
```

## Quick start — local, no Docker

Requirements: Python 3.11+, Node.js 20+, git, and a shell.

### 1. Install the Python packages

```bash
python -m venv .venv
# Windows:
.venv\Scripts\python.exe -m pip install -e packages/analyzer -e packages/runner -e packages/verifier -e apps/api
# macOS / Linux:
# .venv/bin/python -m pip install -e packages/analyzer -e packages/runner -e packages/verifier -e apps/api
```

### 2. Start the API

```bash
.venv\Scripts\python.exe -m uvicorn redline_api.main:app --host 127.0.0.1 --port 8000
```

- API base: `http://127.0.0.1:8000`
- Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`
- Local database: `data/redline.db` (SQLite, ignored by git)

### 3. Start the web dashboard

```bash
cd apps/web
npm install
npm run dev
```

Open `http://127.0.0.1:5173` and click **Run demo scan**. The Vite dev server proxies `/api` to `127.0.0.1:8000`, including the SSE log stream.

The scan maps 6 endpoints, verifies 3 candidate bugs, and shows the endpoint risk map, finding states, captured exploit tests, sandbox command outcomes, minimal diff, policy gate, and live run logs.

## Optional Docker stack

Docker is optional. The local flow above does not need it.

```bash
docker compose up --build
```

- Web dashboard: `http://127.0.0.1:8080`
- API: `http://127.0.0.1:8000`
- Database: PostgreSQL 16 with a named volume

The API container runs Alembic migrations on startup and uses the local runner inside the non-root API container. The compose stack does not mount the Docker socket.

### Optional Docker sandbox runner

For a bare-metal API process with Docker available, Redline can run each test command in a fresh sandbox container:

```bash
docker build -f docker/sandbox.Dockerfile -t redline-sandbox:local .
# Windows PowerShell:
$env:REDLINE_RUNNER="docker"
.venv\Scripts\python.exe -m uvicorn redline_api.main:app --host 127.0.0.1 --port 8000
```

The Docker runner uses `--network none`, a read-only root filesystem, user `10001:10001`, dropped capabilities, `no-new-privileges`, and hard CPU, memory, PID, and file-descriptor limits. Only the temporary target copy is mounted.

## API endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/runs` | Queue a scan. Body: `{"target_path": "fixtures/fastapi-vuln-demo"}`. The target is optional and defaults to the demo fixture. |
| `GET` | `/api/runs/{id}` | Run status, counts, and endpoint risk map. |
| `GET` | `/api/runs/{id}/findings` | Findings for a run with their current states. |
| `GET` | `/api/findings/{id}/evidence` | Evidence attempts, exploit test, patch, command outcomes, and gate checks. |
| `POST` | `/api/findings/{id}/reverify` | Queue fresh verification for one finding. |
| `GET` | `/api/runs/{id}/logs` | Server-Sent Events stream of scrubbed run logs. |
| `GET` | `/api/health` | Service health check. |

Runs and reverification jobs execute on a bounded background worker pool. A finding state comes only from verifier gate evidence: `HYPOTHESIZED`, `CONFIRMED`, `PATCHED`, `VERIFIED`, or `UNVERIFIED`.

## Finding state rules

- Never mark a finding `CONFIRMED` without a captured reproduction artifact.
- Never mark a patch `VERIFIED` unless the exploit test fails on the patched target and existing regression tests pass.
- Redact secrets, bearer tokens, connection strings, and private keys before saving logs.
- Prefer small, reviewable diffs.
- Run tests and typechecks after edits, and report exact pass/fail counts.

The strict gate requires all five checks:

1. Baseline exploit test exits `0`.
2. Baseline regression suite exits `0`.
3. Non-empty patch evidence is present.
4. Patched exploit test exits exactly `1`.
5. Patched regression suite exits `0`.

Any timeout fails its check.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `REDLINE_DATABASE_URL` or `DATABASE_URL` | `sqlite:///data/redline.db` | Database URL. `postgres://` and `postgresql://` become `postgresql+psycopg://`. |
| `REDLINE_WORKSPACE_ROOT` | repository root | Base directory for relative target paths. |
| `REDLINE_DEFAULT_TARGET` | `fixtures/fastapi-vuln-demo` | Target used when `POST /api/runs` sends no target. |
| `REDLINE_RUNNER` | `local` | `local` or `docker`. |
| `REDLINE_MAX_WORKERS` | `2` | Background worker threads for runs and reverification. |
| `REDLINE_SSE_HEARTBEAT_S` | `15` | SSE keep-alive interval in seconds. |
| `POSTGRES_PASSWORD` | `redline` | Compose-only demo database password. |

## Database migrations

Alembic owns the schema. The initial migration creates `runs`, `run_endpoints`, `findings`, `finding_evidence`, and `run_logs`.

```bash
# Apply to the configured database:
.venv\Scripts\python.exe -m alembic -c apps/api/alembic.ini upgrade head

# Apply to a specific SQLite file:
.venv\Scripts\python.exe -m alembic -c apps/api/alembic.ini -x database_url=sqlite:///./data/redline.db upgrade head

# Preview PostgreSQL DDL without a server:
.venv\Scripts\python.exe -m alembic -c apps/api/alembic.ini -x database_url=postgresql+psycopg://redline:redline@localhost/redline upgrade head --sql
```

## Checks

```bash
# Python suites
.venv\Scripts\python.exe -m pytest fixtures/fastapi-vuln-demo/tests -q
.venv\Scripts\python.exe -m pytest packages/analyzer/tests -q
.venv\Scripts\python.exe -m pytest packages/runner/tests -q
.venv\Scripts\python.exe -m pytest packages/verifier/tests -q
.venv\Scripts\python.exe -m pytest apps/api/tests -q

# Web typecheck and production build
cd apps/web && npm run build
```

The local runner applies OS resource limits only on Linux. Windows gets the wall-clock timeout, output caps, environment allowlist, and process-tree kill. The Docker runner gives equal hard limits on every platform where Docker runs.

## Docs

- [`docs/README.md`](docs/README.md) — hackathon project write-up: theme, problem, solution, stack, workflow, impact, and prototype notes.
- [`docs/architecture.md`](docs/architecture.md) — components, finding states, gate logic, data model, API, UI, and sandbox design.
- [`AGENTS.md`](AGENTS.md) — mandatory finding-state and log-redaction rules.
