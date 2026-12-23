# Redline — Autonomous API Security & Exploit-Triage Agent

## Title & Theme

**Redline** is an autonomous API security and exploit-triage agent built for **CODEATHON '27**, under the **AI & Intelligent Automation** theme.

The project explores a practical form of automation for security work: not just listing probable bugs, but reproducing them, proposing small fixes, and proving the fix with evidence. The current prototype uses deterministic analysis, test synthesis, sandboxed execution, and a strict verification gate. Its interfaces leave room for bounded model adapters later without letting a model declare a vulnerability "verified."

## Problem Statement

API security reviews often produce a long list of warnings. Three problems make those warnings hard to trust and hard to act on:

1. **Hypotheses look like facts.** A scanner may report a missing authorization check or unsafe query without proof that the bug is reachable. Teams then spend time manually reproducing candidates or ignoring them.
2. **A patch is not proof of a fix.** A code change can block the reported exploit while breaking normal behavior. Reviewers need both the reproduction and the regression result.
3. **Evidence gets lost.** Exploit scripts, command exit codes, patches, logs, and regression output live in separate tools. Reviewers cannot quickly see why a finding is considered fixed.

Security automation needs a clear chain of evidence: candidate → reproduction artifact → patch → patched exploit fails → regression suite passes. Redline makes that chain the product.

## Proposed Solution & Uniqueness

Redline is an end-to-end triage loop for API findings:

1. **Map the API surface.** The deterministic analyzer reads `openapi.json` and Python AST source. It maps each route's method, path, auth dependency, and database sink. It emits a small endpoint risk map and candidate hypotheses.
2. **Reproduce before confirming.** For each supported candidate, the verifier generates a self-contained pytest exploit test. The test must pass on the vulnerable baseline. The captured test content is stored as the reproduction artifact. A finding cannot become `CONFIRMED` without it.
3. **Patch minimally.** The patcher builds a small single-file unified diff and applies it with `git apply` inside a temporary copy. The original target is never modified.
4. **Run the strict gate.** The same exploit test must fail on the patched copy with exit code `1`. Existing regression tests must pass before and after the patch. A timeout always fails its check.
5. **Expose evidence, not badges.** The API stores endpoint maps, findings, evidence attempts, gate checks, and scrubbed logs. The React dashboard shows the exact backend state, the captured exploit test, the command outcomes, the diff, and each gate check. `VERIFIED` appears only when the backend returns that state.
6. **Stream progress and support re-verification.** Runs and reverification jobs run on a background worker pool. Logs stream over Server-Sent Events after redaction. Any completed finding can be re-verified, which appends a new evidence attempt.

What makes it different from a scanner-only tool:

- **Evidence-backed state machine.** The only allowed states are `HYPOTHESIZED`, `CONFIRMED`, `PATCHED`, `VERIFIED`, and `UNVERIFIED`. Database check constraints enforce the set.
- **Proof over prediction.** The exploit test is captured and rerun against the patched copy. The state comes from exit codes and gate checks, not from a model's opinion.
- **Deterministic core, bounded extension points.** Analysis, patch application, tests, limits, and redaction are deterministic. A future model adapter can suggest candidates or repairs, but the same verifier gate still decides whether a patch is `VERIFIED`.
- **Review-friendly output.** Findings show a minimal diff and four command outcomes instead of a vague severity score.
- **Practical local demo.** The included FastAPI fixture has three deliberate vulnerabilities (BOLA/IDOR, missing authentication, SQL injection) and three clean negative-control routes.

## Tech Stack

| Layer | Tools |
| --- | --- |
| Analyzer | Python, `ast`, OpenAPI JSON parsing, deterministic rules |
| Sandbox runner | Python subprocess runner (local), optional Docker CLI runner, POSIX `resource` limits on Linux, Docker isolation flags |
| Verifier | Generated pytest exploit tests, `difflib` unified diffs, `git apply`, strict gate |
| Control plane | FastAPI, Pydantic, SQLAlchemy 2, Alembic, background worker threads, SSE |
| Database | SQLite locally; PostgreSQL 16 in Compose; JSON/JSONB schema variant |
| Web UI | React 19, TypeScript, Vite, plain CSS |
| Tests | pytest for fixture, analyzer, runner, verifier, and API integration; TypeScript check and Vite build for UI |
| Optional packaging | Docker, Docker Compose, nginx reverse proxy |

## Architecture & Workflow

```text
Target API (fixture)
        │
        ▼
Deterministic analyzer ──► endpoints + candidate findings (HYPOTHESIZED)
        │
        ▼
Verifier
  ├─ generate exploit test
  ├─ copy target to temporary workspace
  ├─ run baseline exploit + baseline regression
  ├─ build and git-apply minimal patch
  ├─ run patched exploit + patched regression
  └─ evaluate strict gate
        │
        ▼
FastAPI control plane
  ├─ stores runs, endpoints, findings, evidence attempts, scrubbed logs
  ├─ streams SSE logs
  └─ supports reverify (appends a new evidence attempt)
        │
        ▼
React dashboard
  endpoint risk map · finding list · evidence viewer · diff inspector · policy gate · live logs
```

### Finding state machine

| State | Meaning |
| --- | --- |
| `HYPOTHESIZED` | The analyzer found a candidate. It is not proof. |
| `CONFIRMED` | The baseline exploit test passed and its reproduction artifact was captured. |
| `PATCHED` | The candidate is confirmed and a non-empty patch exists, but full verification did not pass. |
| `VERIFIED` | All five strict gate checks passed. |
| `UNVERIFIED` | Required proof is missing, a command failed or timed out, or verification could not run. |

The five gate checks are:

1. Baseline exploit test exits `0`.
2. Baseline regression suite exits `0`.
3. Non-empty patch evidence is present.
4. Patched exploit test exits exactly `1`.
5. Patched regression suite exits `0`.

Any timeout fails the associated check. The API also applies a defensive check so a gate result cannot promote a finding without a captured reproduction artifact or matching exit codes.

### Deterministic logic vs. model hooks

| Stage | Current implementation | Model hook boundary |
| --- | --- | --- |
| Route mapping | AST + OpenAPI parser | A model could later add candidate hypotheses or explanations, but cannot confirm them. |
| Exploit synthesis | Rule-keyed deterministic pytest templates | A model could propose additional tests, which still must pass the same baseline/patched gate. |
| Repair | Minimal deterministic diff recipes | A model could propose a patch, which must remain a small unified diff and pass `git apply` plus the strict gate. |
| Execution | Local or Docker sandbox runner | Not delegated to a model. |
| Verification | Exit-code gate and artifact checks | Not delegated to a model. |

No vendor SDK or API key is required for the current prototype. There is no hardcoded model provider.

### Data and API

The control plane persists `runs`, `run_endpoints`, `findings`, `finding_evidence`, and `run_logs`. Evidence is append-only per finding attempt, so reverification keeps the earlier proof. Logs are scrubbed for secrets, bearer tokens, connection strings, JWT/known token shapes, and private keys before saving and streaming.

Main routes:

- `POST /api/runs`
- `GET /api/runs/{id}`
- `GET /api/runs/{id}/findings`
- `GET /api/findings/{id}/evidence`
- `POST /api/findings/{id}/reverify`
- `GET /api/runs/{id}/logs` (SSE)

See [`architecture.md`](architecture.md) for full component and schema details.

## Expected Impact

- **Faster triage.** Reviewers see a reproduction, a minimal patch, and regression results in one place instead of repeating manual checks.
- **Fewer false "fixed" claims.** A finding cannot show `VERIFIED` unless the exploit fails after patching and regression tests pass.
- **Safer automation.** Untrusted tests run in a temporary copy with environment allowlists, timeouts, output caps, and, on Linux or Docker, hard resource limits and network isolation.
- **Better review artifacts.** The exploit test, diff, command outputs, and gate checks can be inspected directly. This is useful for code review, audit notes, and security education.
- **Extensible foundation.** New deterministic rules can add new templates and recipes. Later, bounded model adapters can assist with triage or repair suggestions without replacing the evidence gate.

In a production setting, the same loop could be pointed at larger API codebases, with additional rule templates and a PostgreSQL deployment. The prototype deliberately stays small enough to run locally and demonstrate the evidence chain end to end.

## Prototype / Repo Notes

### Demo fixture

`fixtures/fastapi-vuln-demo` contains:

- `GET /api/invoices/{invoice_id}` — BOLA/IDOR: authenticates the caller but does not check ownership.
- `POST /api/admin/users/{user_id}/deactivate` — missing authentication.
- `GET /api/projects/search?q=` — SQL injection through an f-string query.
- Clean controls: `GET /api/health`, `GET /api/invoices`, `GET /api/profile`.

The demo tokens in the fixture (`demo-token-alice`, `demo-token-bob`, `demo-token-admin`) are fake values. The app is intentionally vulnerable and must never be deployed.

### Run locally

```bash
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e packages/analyzer -e packages/runner -e packages/verifier -e apps/api

# Terminal 1 — API
.venv\Scripts\python.exe -m uvicorn redline_api.main:app --host 127.0.0.1 --port 8000

# Terminal 2 — web
cd apps/web
npm install
npm run dev
```

Open `http://127.0.0.1:5173` and click **Run demo scan**. The full local scan takes about 30 seconds because it runs four pytest commands for each of three findings.

### Optional Docker

```bash
docker compose up --build
```

- Dashboard: `http://127.0.0.1:8080`
- API: `http://127.0.0.1:8000`
- PostgreSQL 16 stores runs, findings, evidence, and logs.

The Compose API container runs the local runner as a non-root user inside the API container. For per-command container isolation, build `docker/sandbox.Dockerfile` and set `REDLINE_RUNNER=docker` when running the API on a host with Docker.

### Verification status of this prototype

- Python test suites cover the fixture, analyzer, runner (local plus Docker command construction), verifier, and a full API integration scan with SQLite.
- The web UI passes `tsc --noEmit` and `vite build`. A real local scan was viewed in the browser through the Vite dev server and FastAPI.
- Alembic upgrade/downgrade is tested on SQLite, and PostgreSQL DDL generation is tested offline. The Docker Compose stack was started with a live PostgreSQL 16 database: migrations ran at startup, a scan through the nginx proxy produced 3 `VERIFIED` findings with captured artifacts, and reverify produced attempt 2.
- The Docker sandbox runner (`REDLINE_RUNNER=docker`) was run on a Docker-enabled host. It produced 3 `VERIFIED` findings and a reverified attempt 2 with the `redline-sandbox:local` image.
- Sandbox containers are not tested on Linux hosts; the Docker runner was verified on Windows with Docker Desktop.

### Repository docs

- [`../README.md`](../README.md) — quick start, commands, API, configuration.
- [`architecture.md`](architecture.md) — detailed architecture and design.
- [`../AGENTS.md`](../AGENTS.md) — mandatory agent rules.
