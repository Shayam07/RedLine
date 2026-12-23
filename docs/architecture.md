# Redline Architecture

## 1. Purpose

Redline is a single-repository control plane for evidence-backed API vulnerability triage. It turns candidate findings into captured exploit tests, applies minimal patches in an isolated copy, and records the proof required for a finding to reach `VERIFIED`.

The design keeps the security-critical stages deterministic. A future LLM adapter can assist with triage or repair suggestions, but it cannot promote a finding state. Only the verifier gate does that.

## 2. Component map

```text
┌─────────────────────────────────────────────────────────────────────┐
│ apps/web — React + TypeScript + Vite                                │
│ endpoint risk map · finding list · evidence viewer · diff inspector │
│ policy gate · live SSE logs · Run demo scan · Reverify              │
└───────────────────────────────┬─────────────────────────────────────┘
                                │ /api (Vite proxy or nginx proxy)
┌───────────────────────────────▼─────────────────────────────────────┐
│ apps/api — FastAPI control plane                                    │
│ routes · SQLAlchemy models · Alembic · background RunOrchestrator   │
│ LogBroker / SSE stream · log redaction before persistence           │
└───────────────┬───────────────────────────────┬─────────────────────┘
                │                               │
     ┌──────────▼──────────┐         ┌──────────▼──────────┐
     │ packages/analyzer   │         │ packages/verifier   │
     │ OpenAPI + AST map   │         │ exploit synthesis   │
     │ candidate rules     │         │ patch recipes       │
     └─────────────────────┘         │ strict gate         │
                                     └──────────┬──────────┘
                                                │ SandboxRunner protocol
                                     ┌──────────▼──────────┐
                                     │ packages/runner     │
                                     │ LocalSubprocess     │
                                     │ DockerCliRunner     │
                                     │ scrubbing / limits  │
                                     └─────────────────────┘
```

### Package responsibilities

| Component | Responsibility | Key files |
| --- | --- | --- |
| `packages/analyzer` | Parse FastAPI routes and OpenAPI metadata. Map auth dependencies and DB sinks. Emit endpoints and `CandidateFinding` objects. | `redline_analyzer/scanner.py`, `ast_mapper.py`, `openapi.py`, `models.py` |
| `packages/runner` | Execute `python <args>` in a constrained environment. Enforce timeout, output caps, and resource limits. Scrub output and environment. | `redline_runner/sandbox.py`, `docker.py`, `scrub.py`, `models.py` |
| `packages/verifier` | Synthesize exploit tests, build single-file unified diffs, apply with `git apply`, run baseline and patched commands, evaluate the gate. | `redline_verifier/exploit.py`, `patcher.py`, `gate.py`, `pipeline.py`, `models.py` |
| `apps/api` | Expose REST/SSE endpoints, orchestrate background scans and reverify jobs, persist evidence, redact logs, run migrations. | `redline_api/routes.py`, `orchestrator.py`, `models.py`, `sse.py`, `main.py` |
| `apps/web` | Display live run state and evidence without inventing states or badges. | `src/App.tsx`, `src/api.ts`, `src/types.ts`, `src/styles.css` |
| `fixtures/fastapi-vuln-demo` | Controlled target with 3 deliberate vulnerabilities and 3 clean negative controls. | `app/main.py`, `app/auth.py`, `app/database.py`, `tests/test_api.py` |

## 3. End-to-end workflow

```mermaid
sequenceDiagram
    participant U as User / UI
    participant A as FastAPI control plane
    participant O as RunOrchestrator
    participant N as Analyzer
    participant V as Verifier
    participant S as Sandbox runner

    U->>A: POST /api/runs
    A->>A: create Run(status=queued)
    A-->>U: 202 + run id
    A->>O: submit(run_id)
    O->>O: status=running, log run.started
    O->>N: analyze_target(target)
    N-->>O: endpoints + candidates
    O->>O: save endpoint map and findings (HYPOTHESIZED)
    loop each candidate
        O->>O: log verification.started
        O->>V: verify_candidate(candidate, target, runner)
        V->>V: synthesize exploit test
        V->>V: copy target to temporary workspace
        V->>S: baseline exploit pytest
        V->>S: baseline regression pytest
        V->>V: build diff and git apply in temp copy
        V->>S: patched exploit pytest
        V->>S: patched regression pytest
        V->>V: evaluate_verification_gate
        V-->>O: VerificationResult + evidence
        O->>O: append FindingEvidence, update Finding.state
        O->>O: log finding.verified / finding.updated
    end
    O->>O: log run.completed, status=completed
    U->>A: GET /api/runs/{id} (poll)
    U->>A: GET /api/runs/{id}/findings
    U->>A: GET /api/findings/{id}/evidence
    U->>A: GET /api/runs/{id}/logs (SSE)
    U->>A: POST /api/findings/{id}/reverify
```

### Target isolation

`verify_candidate` never runs commands in the original target directory. It copies the target into a `TemporaryDirectory`, writes the exploit test into `.redline_tests/`, and applies the patch only inside that copy. The original fixture is verified unchanged by tests.

`POST /api/findings/{id}/reverify` queues a new verification job only after the original run is `completed`. A per-finding lock rejects a second concurrent reverify request with HTTP 409. A new evidence attempt is appended rather than overwriting earlier attempts.

## 4. Finding state machine and gate

### Allowed states

`HYPOTHESIZED`, `CONFIRMED`, `PATCHED`, `VERIFIED`, `UNVERIFIED`.

The set is defined in `packages/verifier/redline_verifier/models.py` and enforced by database check constraints on `findings.state` and `finding_evidence.state`.

### State transitions

```text
HYPOTHESIZED
     │ verifier runs
     ▼
baseline exploit exit 0?
     ├── no ──► UNVERIFIED
     └── yes ──► artifact captured
                    │
                    ▼
               CONFIRMED
                    │ patch present
                    ├── no ──► CONFIRMED
                    └── yes ──► PATCHED
                                    │ all five gate checks pass
                                    ├── no ──► PATCHED (or UNVERIFIED on timeout/mismatch)
                                    └── yes ──► VERIFIED
```

If verification raises an error or cannot produce an artifact, the orchestrator records an `UNVERIFIED` evidence attempt with the scrubbed error. It never marks that attempt `CONFIRMED`.

### Strict gate checks

| Check name | Required result |
| --- | --- |
| `baseline_exploit_reproduced` | Baseline exploit exits `0` and did not time out. |
| `baseline_regression_passes` | Baseline regression suite exits `0` and did not time out. |
| `patch_present` | Patch text is non-empty. |
| `patched_exploit_fails` | Patched exploit exits exactly `1` and did not time out. |
| `patched_regression_passes` | Patched regression suite exits `0` and did not time out. |

A timeout always fails its check. Decision logic:

- All checks pass → `VERIFIED`.
- Baseline exploit passed, patch present, but full verification failed → `PATCHED`.
- Baseline exploit passed with no patch → `CONFIRMED`.
- Baseline exploit did not pass → `UNVERIFIED`.

### Defence in depth in the API

Before writing evidence, `RunOrchestrator._record_result` rechecks:

- `artifact_captured` is true only when the exploit test content is non-empty, the baseline exploit exited `0`, and it did not time out.
- A `CONFIRMED`, `PATCHED`, or `VERIFIED` state is downgraded to `UNVERIFIED` if no artifact was captured.
- `VERIFIED` is downgraded to `UNVERIFIED` unless the gate says verified and the patched exploit/regression exit codes match.

## 5. Deterministic core vs. bounded model hooks

| Concern | Deterministic implementation | Future model boundary |
| --- | --- | --- |
| Route and sink mapping | `ast_mapper.py` + `openapi.py` | A model adapter could add suggested hypotheses. It cannot confirm or patch. |
| Exploit test synthesis | `exploit.py` rule-keyed templates | A model could propose tests; they still run through the baseline/patched gate. |
| Repair proposals | `patcher.py` recipe replacements and unified diff | A model could propose a small diff; `git apply` and the strict gate still decide the result. |
| Execution | `SandboxRunner` protocol | Not delegated. |
| Redaction | `scrub.py` | Not delegated. |
| Verification decision | `gate.py` | Not delegated. |

Current supported candidates are tied to exact rules, routes, and metadata so they cannot drift to another endpoint accidentally:

- `REDLINE-BOLA-001` on `GET /api/invoices/{invoice_id}`
- `REDLINE-AUTH-001` on `POST /api/admin/users/{user_id}/deactivate`
- `REDLINE-SQLI-001` on `GET /api/projects/search`

Unsupported candidates raise `UnsupportedFindingError` or return no template. No model provider or API key is required. The `VerificationResult`, `CandidateFinding`, `ExploitTest`, and `RepairProposal` models provide typed boundaries for later adapters without vendor lock-in.

## 6. Sandbox and runner design

### Shared `SandboxRunner` protocol

Both runners implement:

```python
class SandboxRunner(Protocol):
    mode: str
    def run_python(self, cwd: Path, args: Sequence[str]) -> CommandResult: ...
```

### Local runner

`LocalSubprocessRunner` runs `sys.executable <args>` in a child process.

- **Environment:** allowlisted values only. Host secret-like names are dropped even if allowlisted.
- **Output:** stdout and stderr are capped at `max_output_bytes`; output is scrubbed before returning.
- **Timeout:** wall-clock timeout kills the process tree (`taskkill /T /F` on Windows, process-group kill on POSIX).
- **Linux limits:** `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, and `RLIMIT_CORE` via a pre-exec hook.
- **Windows:** wall-clock timeout, output caps, environment allowlist, and process-tree kill. POSIX `resource` limits are not available; use the Docker runner for hard CPU/RAM/PID limits on every platform.

`CommandResult` contains `mode`, `argv`, `exit_code`, scrubbed `stdout`/`stderr`, `timed_out`, `duration_ms`, and `output_truncated`.

### Optional Docker runner

`DockerCliRunner` runs each test command in a fresh `docker run --rm` container:

- `--network none`
- `--read-only` root filesystem with a bounded `/tmp` tmpfs
- `--user 10001:10001`
- `--cap-drop ALL`
- `--security-opt no-new-privileges`
- `--pids-limit`, `--memory`, `--memory-swap`, `--cpus`, `--ulimit nofile`
- only the temporary workspace copy bind-mounted at `/workspace`
- explicit `--env` values only, no host secrets

The Docker CLI itself receives only a small non-secret host environment allowlist. On timeout, Redline kills the CLI process and runs `docker rm -f <container>`.

The sandbox image is defined in `docker/sandbox.Dockerfile` and installs fixture dependencies as root, then switches to user `10001:10001`. The workspace copy is made group/other writable before mount so the non-root container user can run `git apply` on the temporary copy.

### Log redaction

`packages/runner/redline_runner/scrub.py` removes:

- private key blocks
- authorization headers
- credentials in connection strings
- Bearer/Basic tokens
- JWTs and known token prefixes
- key/value pairs for names such as `password`, `token`, `api_key`, `secret`, and `private_key`

`apps/api/redline_api/orchestrator.py` scrubs every log message and structured data value before inserting a `run_logs` row. SSE only streams persisted, scrubbed rows. Command stdout/stderr are scrubbed by the runner before evidence is saved. The exploit test artifact and patch are stored as captured evidence, not as logs.

## 7. Control plane design

### Database schema

| Table | Purpose | Important columns |
| --- | --- | --- |
| `runs` | One scan of a target. | `id`, `target_path`, `runner_mode`, `status`, `error`, timestamps, `endpoint_count`, `candidate_count`, `verified_count` |
| `run_endpoints` | Endpoint risk map for a run. | `run_id`, `position`, `method`, `path`, `auth`, `db_sink`, `risk`, `finding_keys` |
| `findings` | One candidate finding and its current state. | `run_id`, `finding_key`, `rule_id`, `category`, `title`, `severity`, `metadata`, `state` |
| `finding_evidence` | Append-only evidence attempts. | `finding_id`, `attempt`, `state`, `artifact_captured`, `error`, `exploit_test`, `repair`, four command outcomes, `gate` |
| `run_logs` | Scrubbed log stream with replay. | `run_id`, `event`, `level`, `message`, `data`, `created_at` |

Portable SQLAlchemy types are used. JSON columns use a PostgreSQL `JSONB` variant while compiling to ordinary JSON on SQLite. Timestamps are timezone-aware. Cascading deletes keep runs self-contained. Check constraints enforce run statuses and finding states. Unique constraints prevent duplicate finding keys per run and duplicate evidence attempt numbers per finding.

### Migrations

Alembic lives in `apps/api/migrations`. `0001_initial` creates the full schema. `migrations/env.py` resolves the database URL from:

1. `-x database_url=...` override
2. `REDLINE_DATABASE_URL` or `DATABASE_URL`
3. default local SQLite file

PostgreSQL URLs are normalized to `postgresql+psycopg://`. Offline SQL generation works without a server and emits PostgreSQL `JSONB`, `SERIAL`, and `ON DELETE CASCADE` clauses.

### Background orchestration

`RunOrchestrator` uses a `ThreadPoolExecutor` sized by `REDLINE_MAX_WORKERS`.

- `submit_run` queues a full scan.
- `execute_run` analyzes the target, stores endpoints and findings, verifies each candidate, logs progress, and completes the run.
- Candidate verification failures are recorded as `UNVERIFIED` evidence; other candidates continue.
- A run-level exception marks the run `failed` with a scrubbed error and emits `run.failed`.
- `submit_reverify` queues a single-finding verification after the original run completes.
- Each job uses short-lived SQLAlchemy sessions around transactions and releases the connection during pytest execution.

The API lifespan creates tables for local convenience and shuts down the worker pool on exit. Alembic remains the schema authority for deployments and migrations.

### REST and SSE endpoints

| Method | Path | Behavior |
| --- | --- | --- |
| `GET` | `/api/health` | Returns `{"status": "ok", "service": "redline-api"}`. |
| `POST` | `/api/runs` | Validates target directory, creates a `queued` run, queues the job, returns `202` with the run. |
| `GET` | `/api/runs/{id}` | Returns run metadata, counts, and endpoint risk map. |
| `GET` | `/api/runs/{id}/findings` | Returns all findings for the run with current backend states. |
| `GET` | `/api/findings/{id}/evidence` | Returns finding state, `latest` evidence, and all attempts in order. |
| `POST` | `/api/findings/{id}/reverify` | Returns `202` with `status="queued"`; rejects with `409` while the original run is active or a reverify is already running. |
| `GET` | `/api/runs/{id}/logs` | `text/event-stream` with persisted logs replayed first, then live events until a terminal run event. |

`target_path` may be absolute or relative to the workspace root. Unknown resources return `404`. Missing target directories return `400`.

### SSE streaming

`LogBroker` keeps an in-process subscriber set per run. The orchestrator persists a `RunLog` row, then publishes the same scrubbed event to live subscribers. The SSE generator:

1. Subscribes to the broker before reading saved logs, so events cannot be missed in the gap.
2. Replays existing log rows in `id` order.
3. Streams live rows, skipping duplicates already replayed.
4. Sends a keep-alive comment on the configured heartbeat interval.
5. Ends on `run.completed` / `run.failed` or when the run status is terminal.
6. Unsubscribes on client disconnect.

In local development, Vite proxies `/api` to the API. In Compose, nginx proxies `/api/` with buffering disabled so SSE frames pass through immediately.

## 8. Web UI design

`apps/web` is a single-page React + TypeScript dashboard built with Vite.

- **Run bar:** `Run demo scan` button, backend status, target name, start time, sandbox mode.
- **Summary stats:** endpoints mapped, candidates, verified count, backend run status. Verified styling appears only from `run.verified_count` and backend states.
- **Endpoint risk map:** every mapped route with method, path, auth, DB sink, and clean/high-risk badge. High-risk rows with a linked finding select that finding.
- **Finding list:** candidate cards with rule id, title, endpoint, category, severity, and exact backend state badge.
- **Evidence viewer:** selected finding's description, remediation, attempt count, backend state, captured exploit test file, and four command outcome cards (baseline exploit, baseline regression, patched exploit, patched regression) with exit code and expandable output.
- **Diff inspector:** minimal patch from the latest evidence attempt with line-level add/delete/hunk styling.
- **Policy gate:** reproduction artifact status, overall gate verdict, all five checks with pass/fail details, and failure reasons.
- **Live logs:** SSE event list with time, event name, level styling, and auto-scroll.
- **Reverify:** queues a backend reverify and polls evidence until a new attempt appears; it never optimistically changes the state.

State handling:

- The last run id is saved in `localStorage`.
- Active runs poll `GET /api/runs/{id}` and findings every second.
- Evidence reloads when the selected finding's backend `updated_at` changes.
- SSE terminal events close the EventSource to prevent reconnect loops.
- Missing saved runs clear local storage and return to the empty state.

## 9. Docker and deployment

### Local non-Docker

- API: `uvicorn redline_api.main:app --host 127.0.0.1 --port 8000`
- Web: Vite dev server at `127.0.0.1:5173` with `/api` proxy
- Database: SQLite `data/redline.db`

### Compose stack (`docker-compose.yml`)

- `db`: PostgreSQL 16 with health check and named volume.
- `api`: full `python:3.13` image (git comes from the base image, so no `apt-get` runs at build time), non-root user `10001:10001`, editable packages, migrations at startup, uvicorn on port 8000, health check.
- `web`: Node 24 build stage and nginx runtime, proxies `/api/` to `api:8000` with SSE buffering disabled, port 8080 on the host.

The Compose API uses `REDLINE_RUNNER=local` inside its container. It does not mount the Docker socket. For per-command container isolation, run the API on a Docker-enabled host with `REDLINE_RUNNER=docker` and the `redline-sandbox:local` image.

### Security notes

- The fixture is intentionally vulnerable. Never deploy it.
- The control plane has no user authentication in this prototype. Bind it to localhost or protect it at a gateway before exposing it.
- Compose uses a demo PostgreSQL password. Set `POSTGRES_PASSWORD` and do not reuse the default outside local development.
- The sandbox runner is a guardrail, not a complete security boundary. Review the threat model before running untrusted third-party code.
