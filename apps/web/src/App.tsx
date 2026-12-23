import { useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  LOG_EVENT_NAMES,
  createRun,
  getFindingEvidence,
  getRun,
  getRunFindings,
  reverifyFinding,
} from "./api";
import type {
  CommandOutcome,
  Endpoint,
  EvidenceAttempt,
  EvidenceResponse,
  Finding,
  FindingState,
  GateCheck,
  LogEvent,
  Repair,
  Run,
  RunStatus,
} from "./types";

const LAST_RUN_KEY = "redline.lastRunId";

const GATE_LABELS: Record<string, string> = {
  baseline_exploit_reproduced: "Baseline exploit reproduces the bug",
  baseline_regression_passes: "Baseline regression suite passes",
  patch_present: "Minimal patch is present",
  patched_exploit_fails: "Patched exploit exits with code 1",
  patched_regression_passes: "Patched regression suite passes",
};

function isActiveRun(run: Run | null): boolean {
  return Boolean(run && (run.status === "queued" || run.status === "running"));
}

function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return "Something went wrong.";
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

function shortTime(value: string | null): string {
  if (!value) return "--:--:--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "--:--:--";
  return date.toLocaleTimeString("en-GB", { hour12: false });
}

function dateTime(value: string | null): string {
  if (!value) return "Not started";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Unknown time";
  return date.toLocaleString("en-GB", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function targetName(path: string | null | undefined): string {
  if (!path) return "No target";
  const parts = path.replaceAll("\\", "/").split("/").filter(Boolean);
  return parts[parts.length - 1] ?? path;
}

function categoryLabel(category: string): string {
  return category.replaceAll("_", " ").toUpperCase();
}

function cleanOutputLine(text: string): string {
  const lines = text
    .split(/\r?\n/)
    .map((item) => item.replace(/\u001b\[[0-9;]*m/g, "").trim())
    .filter((item) => item.length > 0);
  const summary = lines.find((item) =>
    /\b\d+ (passed|failed|error|errors|skipped|deselected)\b/i.test(item),
  );
  if (summary) {
    return summary.replace(/\s+in\s+[\d.]+s.*$/i, "");
  }
  return lines[lines.length - 1] ?? "";
}

function StateBadge({ state }: { state: FindingState }) {
  return (
    <span className={`state-badge state-${state.toLowerCase()}`}>
      {state === "VERIFIED" ? "✓ " : ""}
      {state}
    </span>
  );
}

function MethodPill({ method }: { method: string }) {
  const normalized = method.toLowerCase();
  return <span className={`method method-${normalized}`}>{method}</span>;
}

function EndpointMap({
  endpoints,
  findings,
  selectedFindingId,
  onSelectFinding,
}: {
  endpoints: Endpoint[];
  findings: Finding[];
  selectedFindingId: string | null;
  onSelectFinding: (findingId: string) => void;
}) {
  const findLinked = (endpoint: Endpoint): Finding | null => {
    for (const key of endpoint.finding_keys) {
      const match = findings.find((finding) => finding.finding_key === key);
      if (match) return match;
    }
    return null;
  };

  return (
    <section className="panel" aria-labelledby="risk-map-heading">
      <div className="panel-head">
        <div>
          <div className="mini-label">Step 01 · Deterministic analyzer</div>
          <h2 id="risk-map-heading">Endpoint risk map</h2>
        </div>
        <div className="legend" aria-label="Risk legend">
          <span className="legend-item">
            <span className="legend-dot risk-dot-high" /> High risk
          </span>
          <span className="legend-item">
            <span className="legend-dot risk-dot-clean" /> Clean
          </span>
        </div>
      </div>

      <div className="endpoint-list">
        {endpoints.length === 0 ? (
          <div className="placeholder small">
            Waiting for the analyzer to map routes...
          </div>
        ) : (
          endpoints.map((endpoint, index) => {
            const linked = findLinked(endpoint);
            const selected = Boolean(linked && linked.id === selectedFindingId);
            const isClean = endpoint.risk === "clean";
            return (
              <button
                type="button"
                key={`${endpoint.method}-${endpoint.path}-${index}`}
                className={`endpoint-row ${selected ? "selected" : ""}`}
                onClick={() => linked && onSelectFinding(linked.id)}
                disabled={!linked}
                title={
                  linked
                    ? `Open ${linked.rule_id}`
                    : "No candidate finding for this clean route"
                }
              >
                <MethodPill method={endpoint.method} />
                <span className="endpoint-main">
                  <code className="endpoint-path">{endpoint.path}</code>
                  <span className="endpoint-summary">
                    {endpoint.summary || endpoint.operation_id}
                  </span>
                  <span className="endpoint-meta">
                    auth: {endpoint.auth}
                    {endpoint.db_sink && endpoint.db_sink !== "none"
                      ? ` · sink: ${endpoint.db_sink}`
                      : ""}
                  </span>
                </span>
                <span
                  className={`risk-pill ${
                    isClean ? "risk-clean" : "risk-high"
                  }`}
                >
                  {isClean ? "CLEAN" : "HIGH RISK"}
                </span>
              </button>
            );
          })
        )}
      </div>
    </section>
  );
}

function FindingsList({
  findings,
  selectedFindingId,
  runActive,
  onSelectFinding,
}: {
  findings: Finding[];
  selectedFindingId: string | null;
  runActive: boolean;
  onSelectFinding: (findingId: string) => void;
}) {
  return (
    <section className="panel" aria-labelledby="findings-heading">
      <div className="panel-head">
        <div>
          <div className="mini-label">Step 02 · Candidate triage</div>
          <h2 id="findings-heading">Findings</h2>
        </div>
        <span className="panel-count">
          {findings.length} {findings.length === 1 ? "candidate" : "candidates"}
        </span>
      </div>

      {findings.length === 0 ? (
        <div className="placeholder small">
          {runActive
            ? "Waiting for candidate findings from the analyzer..."
            : "No candidate findings in this run."}
        </div>
      ) : (
        <div className="finding-list">
          {findings.map((finding) => {
            const selected = finding.id === selectedFindingId;
            return (
              <button
                type="button"
                key={finding.id}
                className={`finding-card ${selected ? "selected" : ""}`}
                onClick={() => onSelectFinding(finding.id)}
                aria-pressed={selected}
              >
                <span className="finding-top">
                  <span className="rule-id">{finding.rule_id}</span>
                  <StateBadge state={finding.state} />
                </span>
                <span className="finding-title">{finding.title}</span>
                <span className="finding-meta">
                  <MethodPill method={finding.method} />
                  <code>{finding.path}</code>
                </span>
                <span className="finding-foot">
                  <span>{categoryLabel(finding.category)}</span>
                  <span>{finding.severity} severity</span>
                </span>
              </button>
            );
          })}
        </div>
      )}
    </section>
  );
}

function CommandCard({
  label,
  outcome,
  expectedExit,
  passText,
  failText = "Gate check failed",
}: {
  label: string;
  outcome: CommandOutcome | null;
  expectedExit: number;
  passText: string;
  failText?: string;
}) {
  if (!outcome) return null;
  const passed = !outcome.timed_out && outcome.exit_code === expectedExit;
  const summary = cleanOutputLine(outcome.stdout);
  const output = [outcome.stdout, outcome.stderr]
    .filter((part) => part.trim().length > 0)
    .join("\n")
    .trim();

  return (
    <div className={`command-card ${passed ? "command-pass" : "command-fail"}`}>
      <div className="command-head">
        <span className="command-label">{label}</span>
        <span className={`command-result ${passed ? "pass" : "fail"}`}>
          {passed ? passText : failText}
        </span>
      </div>
      <div className="command-exit">
        <code>exit {outcome.exit_code ?? "none"}</code>
        <span>
          {outcome.timed_out ? "TIMED OUT" : `${outcome.duration_ms} ms`}
        </span>
      </div>
      {summary ? <div className="command-summary">{summary}</div> : null}
      {output ? (
        <details className="command-output">
          <summary>View command output</summary>
          <pre>{output}</pre>
        </details>
      ) : null}
    </div>
  );
}

function DiffInspector({ repair }: { repair: Repair }) {
  const lines = repair.patch.replace(/\n$/, "").split("\n");
  return (
    <div className="diff-card">
      <div className="diff-head">
        <div>
          <div className="mini-label">Diff inspector · minimal repair</div>
          <div className="diff-summary">{repair.summary}</div>
        </div>
        <code>{repair.file_path}</code>
      </div>
      <pre className="diff-view" aria-label="Minimal patch diff">
        {lines.map((line, index) => {
          let cls = "diff-line";
          if (
            line.startsWith("diff ") ||
            line.startsWith("+++") ||
            line.startsWith("---")
          ) {
            cls += " diff-meta";
          } else if (line.startsWith("@@")) {
            cls += " diff-hunk";
          } else if (line.startsWith("+")) {
            cls += " diff-add";
          } else if (line.startsWith("-")) {
            cls += " diff-del";
          } else {
            cls += " diff-context";
          }
          return (
            <span key={`${index}-${line.slice(0, 12)}`} className={cls}>
              {line || " "}
              {"\n"}
            </span>
          );
        })}
      </pre>
    </div>
  );
}

function GatePanel({
  attempt,
  findingState,
}: {
  attempt: EvidenceAttempt;
  findingState: FindingState;
}) {
  const gate = attempt.gate;
  const checks: GateCheck[] = gate?.checks ?? [];
  const passed = Boolean(
    gate?.verified && attempt.state === "VERIFIED" && findingState === "VERIFIED",
  );

  return (
    <section className="gate-panel" aria-labelledby="gate-heading">
      <div className="gate-head">
        <div>
          <div className="mini-label">Step 03 · Policy gate</div>
          <h3 id="gate-heading">Strict verification gate</h3>
        </div>
        <div className="gate-head-right">
          <span
            className={`artifact-pill ${
              attempt.artifact_captured ? "artifact-good" : "artifact-missing"
            }`}
          >
            {attempt.artifact_captured
              ? "Reproduction artifact captured"
              : "Reproduction artifact missing"}
          </span>
          <span className={`gate-verdict ${passed ? "pass" : "fail"}`}>
            {passed ? "GATE PASSED" : "GATE NOT PASSED"}
          </span>
        </div>
      </div>

      {checks.length === 0 ? (
        <div className="placeholder small">
          No gate checks were recorded for this attempt.
        </div>
      ) : (
        <div className="gate-checks">
          {checks.map((check) => (
            <div
              key={check.name}
              className={`gate-check ${check.passed ? "pass" : "fail"}`}
            >
              <span className="gate-icon" aria-hidden="true">
                {check.passed ? "✓" : "✕"}
              </span>
              <span className="gate-check-body">
                <strong>{GATE_LABELS[check.name] ?? check.name}</strong>
                <span>{check.detail}</span>
              </span>
            </div>
          ))}
        </div>
      )}

      {gate?.reasons && gate.reasons.length > 0 ? (
        <ul className="gate-reasons">
          {gate.reasons.map((reason, index) => (
            <li key={`${index}-${reason.slice(0, 16)}`}>{reason}</li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}

function EvidencePanel({
  finding,
  evidence,
  loading,
  runActive,
  canReverify,
  reverifying,
  notice,
  onReverify,
}: {
  finding: Finding;
  evidence: EvidenceResponse | null;
  loading: boolean;
  runActive: boolean;
  canReverify: boolean;
  reverifying: boolean;
  notice: string | null;
  onReverify: () => void;
}) {
  const attempt = evidence?.latest ?? null;

  return (
    <section className="panel detail-panel" aria-labelledby="detail-heading">
      <div className="detail-head">
        <div className="detail-title-block">
          <div className="rule-row">
            <span className="rule-id">{finding.rule_id}</span>
            <span className="category-pill">
              {categoryLabel(finding.category)}
            </span>
          </div>
          <h2 id="detail-heading">{finding.title}</h2>
          <div className="endpoint-line">
            <MethodPill method={finding.method} />
            <code>{finding.path}</code>
          </div>
          <p className="detail-description">{finding.description}</p>
        </div>
        <div className="detail-actions">
          <StateBadge state={finding.state} />
          <button
            type="button"
            className="secondary-button"
            onClick={onReverify}
            disabled={!canReverify || reverifying || !attempt}
          >
            {reverifying ? (
              <span className="spinner" aria-hidden="true" />
            ) : null}
            {reverifying ? "Reverifying..." : "Reverify"}
          </button>
        </div>
      </div>

      {notice ? (
        <div className="notice" role="status">
          {notice}
        </div>
      ) : null}

      {finding.remediation ? (
        <p className="remediation">
          <strong>Remediation:</strong> {finding.remediation}
        </p>
      ) : null}

      {!attempt ? (
        <div className="placeholder detail-placeholder">
          {loading
            ? "Loading evidence..."
            : runActive
              ? "Verification is still running. Evidence will appear when the gate records an attempt."
              : "No evidence has been recorded for this finding yet."}
        </div>
      ) : (
        <>
          <div className="evidence-meta">
            <span>
              Attempt {attempt.attempt} of {evidence?.attempts.length ?? 1}
            </span>
            <span>Backend state: {evidence?.state ?? attempt.state}</span>
            <span>Recorded {dateTime(attempt.created_at)}</span>
          </div>

          {attempt.error ? (
            <div className="error-inline" role="alert">
              <strong>Verification error:</strong> {attempt.error}
            </div>
          ) : null}

          {attempt.exploit_test ? (
            <div className="artifact-card">
              <div className="artifact-head">
                <div>
                  <div className="mini-label">Captured exploit test</div>
                  <code>{attempt.exploit_test.file_name}</code>
                </div>
                <span className="artifact-state">Reproduction proof</span>
              </div>
              <pre className="code-block">
                <code>{attempt.exploit_test.content.replace(/\n$/, "")}</code>
              </pre>
            </div>
          ) : (
            <div className="placeholder small">
              No exploit test artifact was captured for this attempt.
            </div>
          )}

          <div className="command-grid" aria-label="Sandbox command results">
            <CommandCard
              label="Baseline exploit"
              outcome={attempt.baseline_exploit}
              expectedExit={0}
              passText="Reproduced"
            />
            <CommandCard
              label="Baseline regression"
              outcome={attempt.baseline_regression}
              expectedExit={0}
              passText="Suite green"
            />
            <CommandCard
              label="Patched exploit"
              outcome={attempt.patched_exploit}
              expectedExit={1}
              passText="Exploit blocked"
            />
            <CommandCard
              label="Patched regression"
              outcome={attempt.patched_regression}
              expectedExit={0}
              passText="Suite green"
            />
          </div>

          {attempt.repair ? <DiffInspector repair={attempt.repair} /> : null}

          <GatePanel attempt={attempt} findingState={finding.state} />
        </>
      )}
    </section>
  );
}

function LogsPanel({
  logs,
  runStatus,
}: {
  logs: LogEvent[];
  runStatus: RunStatus | undefined;
}) {
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const streaming = runStatus === "queued" || runStatus === "running";
  const streamLabel =
    runStatus === "completed"
      ? "COMPLETE"
      : runStatus === "failed"
        ? "FAILED"
        : streaming
          ? "STREAMING"
          : "IDLE";

  useEffect(() => {
    const element = bodyRef.current;
    if (element) element.scrollTop = element.scrollHeight;
  }, [logs.length]);

  return (
    <section className="panel logs-panel" aria-labelledby="logs-heading">
      <div className="panel-head">
        <div>
          <div className="mini-label">SSE · scrubbed in real time</div>
          <h2 id="logs-heading">Live run logs</h2>
        </div>
        <span className={`stream-badge ${streaming ? "live" : ""}`}>
          <span className="stream-dot" aria-hidden="true" />
          {streamLabel}
        </span>
      </div>

      <div className="log-body" ref={bodyRef} aria-live="polite">
        {logs.length === 0 ? (
          <div className="placeholder small">
            Logs will stream here when a scan starts.
          </div>
        ) : (
          logs.map((log) => (
            <div key={log.id} className={`log-line log-${log.level}`}>
              <span className="log-time">{shortTime(log.created_at)}</span>
              <span className="log-event">{log.event}</span>
              <span className="log-message">{log.message}</span>
            </div>
          ))
        )}
      </div>
    </section>
  );
}

function EmptyState() {
  return (
    <section className="panel empty-state">
      <div className="empty-steps-index">ANALYZE → REPRODUCE → PATCH → VERIFY</div>
      <h2>Start with the vulnerable FastAPI fixture</h2>
      <p>
        Run the demo scan to map six routes and three candidate bugs. Redline
        writes an exploit test for each candidate, applies a minimal patch in a
        temporary copy, and runs the strict gate before the backend can mark a
        finding <strong>VERIFIED</strong>.
      </p>
      <div className="empty-steps">
        <div>
          <span>01</span>
          <strong>Map the surface</strong>
          <p>OpenAPI and AST analysis list every route, auth rule, and DB sink.</p>
        </div>
        <div>
          <span>02</span>
          <strong>Reproduce the bug</strong>
          <p>The exploit test must pass on the vulnerable baseline.</p>
        </div>
        <div>
          <span>03</span>
          <strong>Patch and prove it</strong>
          <p>The same exploit must fail on the patched copy while regression tests stay green.</p>
        </div>
      </div>
    </section>
  );
}

export default function App() {
  const [runId, setRunId] = useState<string | null>(() =>
    window.localStorage.getItem(LAST_RUN_KEY),
  );
  const [run, setRun] = useState<Run | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    null,
  );
  const [evidence, setEvidence] = useState<EvidenceResponse | null>(null);
  const [logs, setLogs] = useState<LogEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState<boolean>(() =>
    Boolean(window.localStorage.getItem(LAST_RUN_KEY)),
  );
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [reverifying, setReverifying] = useState(false);
  const [reverifyNotice, setReverifyNotice] = useState<string | null>(null);
  const selectedIdRef = useRef<string | null>(null);

  const selectedFinding = useMemo(
    () => findings.find((finding) => finding.id === selectedFindingId) ?? null,
    [findings, selectedFindingId],
  );
  const runActive = isActiveRun(run);

  useEffect(() => {
    selectedIdRef.current = selectedFindingId;
  }, [selectedFindingId]);

  // Load a run from the URL state or saved run id.
  useEffect(() => {
    if (!runId) {
      setRun(null);
      setFindings([]);
      setSelectedFindingId(null);
      setEvidence(null);
      setLogs([]);
      setLoading(false);
      setReverifying(false);
      setReverifyNotice(null);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError(null);
    setFindings([]);
    setSelectedFindingId(null);
    setEvidence(null);
    setReverifying(false);
    setReverifyNotice(null);

    const load = async () => {
      try {
        const [runData, findingsData] = await Promise.all([
          getRun(runId),
          getRunFindings(runId),
        ]);
        if (cancelled) return;
        setRun(runData);
        setFindings(findingsData.findings);
      } catch (caught) {
        if (cancelled) return;
        if (caught instanceof ApiError && caught.status === 404) {
          window.localStorage.removeItem(LAST_RUN_KEY);
          setRunId(null);
          setError("The saved run was not found. Start a new demo scan.");
        } else {
          setError(errorMessage(caught));
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    };

    void load();
    return () => {
      cancelled = true;
    };
  }, [runId]);

  // Keep the first finding selected, or fall back when the list changes.
  useEffect(() => {
    if (findings.length === 0) {
      setSelectedFindingId(null);
      return;
    }
    setSelectedFindingId((current) => {
      if (current && findings.some((finding) => finding.id === current)) {
        return current;
      }
      return findings[0].id;
    });
  }, [findings]);

  // Poll the run and findings while the backend worker is active.
  useEffect(() => {
    if (!runId || !run || (run.status !== "queued" && run.status !== "running")) {
      return;
    }

    let cancelled = false;
    let timer: number | undefined;

    const tick = async () => {
      try {
        const [runData, findingsData] = await Promise.all([
          getRun(runId),
          getRunFindings(runId),
        ]);
        if (cancelled) return;
        setRun(runData);
        setFindings(findingsData.findings);
      } catch (caught) {
        if (!cancelled) setError(errorMessage(caught));
      }
      if (!cancelled) {
        timer = window.setTimeout(tick, 1000);
      }
    };

    timer = window.setTimeout(tick, 700);
    return () => {
      cancelled = true;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [runId, run?.status]);

  // Stream logs over SSE and stop when the run reaches a terminal event.
  useEffect(() => {
    if (!runId) return;

    setLogs([]);
    const source = new EventSource(
      `/api/runs/${encodeURIComponent(runId)}/logs`,
    );

    const listener: EventListener = (rawEvent) => {
      const message = rawEvent as MessageEvent<string>;
      try {
        const event = JSON.parse(message.data) as LogEvent;
        setLogs((current) => {
          if (current.some((item) => item.id === event.id)) return current;
          return [...current, event].sort((a, b) => a.id - b.id);
        });
        if (event.event === "run.completed" || event.event === "run.failed") {
          source.close();
        }
      } catch {
        // Ignore malformed frames. The server only sends JSON data frames.
      }
    };

    for (const name of LOG_EVENT_NAMES) {
      source.addEventListener(name, listener);
    }

    return () => {
      source.close();
    };
  }, [runId]);

  // Load evidence for the selected finding whenever its backend state changes.
  const selectedUpdatedAt = selectedFinding?.updated_at ?? null;
  useEffect(() => {
    if (!selectedFindingId) {
      setEvidence(null);
      setEvidenceLoading(false);
      return;
    }

    let cancelled = false;
    setEvidenceLoading(true);
    getFindingEvidence(selectedFindingId)
      .then((data) => {
        if (cancelled) return;
        setEvidence(data);
        setEvidenceLoading(false);
      })
      .catch((caught) => {
        if (cancelled) return;
        setError(errorMessage(caught));
        setEvidenceLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [selectedFindingId, selectedUpdatedAt]);

  const handleRunDemoScan = async () => {
    if (busy || runActive) return;
    setBusy(true);
    setError(null);
    setReverifyNotice(null);
    try {
      const created = await createRun();
      window.localStorage.setItem(LAST_RUN_KEY, created.id);
      setRun(created);
      setFindings([]);
      setSelectedFindingId(null);
      setEvidence(null);
      setLogs([]);
      setRunId(created.id);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  };

  const handleSelectFinding = (findingId: string) => {
    setSelectedFindingId(findingId);
    setReverifyNotice(null);
  };

  const handleReverify = async () => {
    if (!selectedFinding || reverifying) return;
    const finding = selectedFinding;
    const beforeCount = evidence?.attempts.length ?? 0;

    setReverifying(true);
    setError(null);
    setReverifyNotice("Reverify queued. Waiting for fresh backend evidence...");

    try {
      await reverifyFinding(finding.id);

      const deadline = Date.now() + 120_000;
      let latest: EvidenceResponse | null = null;
      while (Date.now() < deadline) {
        await sleep(1200);
        latest = await getFindingEvidence(finding.id);
        if (latest.attempts.length > beforeCount) break;
      }

      if (!latest || latest.attempts.length <= beforeCount) {
        throw new Error("Reverify did not finish within two minutes.");
      }

      if (selectedIdRef.current === finding.id) {
        setEvidence(latest);
        setReverifyNotice(
          `Reverify finished. Backend state: ${latest.state}.`,
        );
      }

      const findingsData = await getRunFindings(finding.run_id);
      setFindings(findingsData.findings);
    } catch (caught) {
      setError(errorMessage(caught));
      setReverifyNotice(null);
    } finally {
      setReverifying(false);
    }
  };

  const fullGatePassed = Boolean(
    run &&
      run.status === "completed" &&
      run.candidate_count > 0 &&
      run.verified_count === run.candidate_count,
  );

  return (
    <div className="app-shell">
      <div className="app-wrap">
        <header className="app-header">
          <div>
            <div className="eyebrow">
              <span className="brand-dot" aria-hidden="true" />
              Redline · Autonomous API exploit triage
            </div>
            <h1>Security evidence, not guesses.</h1>
            <p className="lede">
              Map API routes, reproduce candidate bugs with exploit tests,
              inspect minimal patches, and mark a finding VERIFIED only when
              the strict backend gate passes.
            </p>
          </div>
          <div className="header-tag">
            <span className="tag-kicker">CODEATHON &rsquo;27</span>
            <span>AI &amp; Intelligent Automation</span>
          </div>
        </header>

        <section className="panel run-bar" aria-label="Run controls">
          <div className="run-bar-main">
            <button
              type="button"
              className="primary-button"
              onClick={handleRunDemoScan}
              disabled={busy || runActive}
            >
              {busy || runActive ? (
                <span className="spinner" aria-hidden="true" />
              ) : null}
              Run demo scan
            </button>

            {run ? (
              <div className="run-meta">
                <span className={`run-status status-${run.status}`}>
                  {run.status}
                </span>
                <span
                  className="run-target"
                  title={run.target_path}
                >
                  target: <code>{targetName(run.target_path)}</code>
                </span>
                <span className="run-time">
                  started {dateTime(run.started_at)}
                </span>
              </div>
            ) : (
              <div className="run-meta muted">
                Runs the FastAPI vulnerable demo fixture with the local sandbox.
              </div>
            )}
          </div>
          <div className="run-bar-side">
            <span className="mode-pill">
              <span className="mode-dot" aria-hidden="true" />
              {run ? `${run.runner_mode} sandbox` : "local sandbox"}
            </span>
          </div>
        </section>

        {error ? (
          <div className="error-banner" role="alert">
            <strong>Request problem:</strong> {error}
          </div>
        ) : null}

        {run?.status === "failed" && run.error ? (
          <div className="error-banner" role="alert">
            <strong>Run failed:</strong> {run.error}
          </div>
        ) : null}

        {loading && !run ? (
          <div className="panel loading-card">Loading saved run...</div>
        ) : null}

        {!loading && !run && !runId ? <EmptyState /> : null}

        {run ? (
          <>
            <section className="stats" aria-label="Run summary">
              <div className="stat">
                <div className="stat-label">Endpoints mapped</div>
                <div className="stat-value">{run.endpoint_count}</div>
                <div className="stat-note">from OpenAPI and AST analysis</div>
              </div>
              <div className="stat">
                <div className="stat-label">Candidates</div>
                <div className="stat-value">{run.candidate_count}</div>
                <div className="stat-note">hypotheses from the analyzer</div>
              </div>
              <div className="stat">
                <div className="stat-label">Verified</div>
                <div
                  className={`stat-value ${
                    run.verified_count > 0 ? "green" : ""
                  }`}
                >
                  {run.verified_count} / {run.candidate_count}
                </div>
                <div className="stat-note">strict gate passed</div>
              </div>
              <div className="stat">
                <div className="stat-label">Backend run status</div>
                <div
                  className={`stat-value stat-status ${
                    run.status === "completed" && fullGatePassed
                      ? "green"
                      : run.status === "failed"
                        ? "red"
                        : ""
                  }`}
                >
                  {run.status}
                </div>
                <div className="stat-note">
                  {fullGatePassed
                    ? "all candidates verified"
                    : runActive
                      ? "worker is running"
                      : "from the control plane"}
                </div>
              </div>
            </section>

            <div className="workspace-grid">
              <div className="column-stack">
                <EndpointMap
                  endpoints={run.endpoints}
                  findings={findings}
                  selectedFindingId={selectedFindingId}
                  onSelectFinding={handleSelectFinding}
                />
                <FindingsList
                  findings={findings}
                  selectedFindingId={selectedFindingId}
                  runActive={runActive}
                  onSelectFinding={handleSelectFinding}
                />
              </div>

              <div className="column-stack">
                {selectedFinding ? (
                  <EvidencePanel
                    finding={selectedFinding}
                    evidence={evidence}
                    loading={evidenceLoading}
                    runActive={runActive}
                    canReverify={run.status === "completed"}
                    reverifying={reverifying}
                    notice={reverifyNotice}
                    onReverify={handleReverify}
                  />
                ) : (
                  <section className="panel detail-panel">
                    <div className="placeholder detail-placeholder">
                      {runActive
                        ? "Waiting for the first finding and its evidence..."
                        : "Select a finding to inspect its evidence."}
                    </div>
                  </section>
                )}
              </div>
            </div>

            <LogsPanel logs={logs} runStatus={run.status} />
          </>
        ) : null}

        <footer className="app-footer">
          <span>
            Redline · deterministic analysis → sandboxed exploit test → minimal
            patch → strict gate
          </span>
          <span>Finding states come only from backend evidence.</span>
        </footer>
      </div>
    </div>
  );
}
