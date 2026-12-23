export type FindingState =
  | "HYPOTHESIZED"
  | "CONFIRMED"
  | "PATCHED"
  | "VERIFIED"
  | "UNVERIFIED";

export type RunStatus = "queued" | "running" | "completed" | "failed";

export interface Endpoint {
  method: string;
  path: string;
  function_name: string;
  file_path: string;
  line: number;
  operation_id: string;
  summary: string;
  auth: string;
  auth_dependencies: string[];
  db_sink: string;
  risk: string;
  finding_keys: string[];
}

export interface Run {
  id: string;
  target_path: string;
  runner_mode: string;
  status: RunStatus;
  error: string | null;
  created_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  endpoint_count: number;
  candidate_count: number;
  verified_count: number;
  endpoints: Endpoint[];
}

export interface Finding {
  id: string;
  run_id: string;
  finding_key: string;
  rule_id: string;
  category: string;
  title: string;
  severity: string;
  method: string;
  path: string;
  function_name: string;
  file_path: string;
  line: number;
  description: string;
  remediation: string;
  confidence: string;
  state: FindingState;
  created_at: string | null;
  updated_at: string | null;
}

export interface FindingsResponse {
  run_id: string;
  total: number;
  findings: Finding[];
}

export interface CommandOutcome {
  exit_code: number | null;
  timed_out: boolean;
  stdout: string;
  stderr: string;
  duration_ms: number;
  mode: string;
  output_truncated: boolean;
}

export interface ExploitTest {
  finding_key: string;
  rule_id: string;
  category: string;
  method: string;
  path: string;
  file_name: string;
  content: string;
}

export interface Repair {
  finding_key: string;
  rule_id: string;
  file_path: string;
  summary: string;
  patch: string;
}

export interface GateCheck {
  name: string;
  passed: boolean;
  detail: string;
}

export interface GateDecision {
  state: FindingState;
  confirmed: boolean;
  verified: boolean;
  checks: GateCheck[];
  reasons: string[];
}

export interface EvidenceAttempt {
  id: number;
  finding_id: string;
  attempt: number;
  state: FindingState;
  artifact_captured: boolean;
  error: string | null;
  exploit_test: ExploitTest | null;
  repair: Repair | null;
  baseline_exploit: CommandOutcome | null;
  baseline_regression: CommandOutcome | null;
  patched_exploit: CommandOutcome | null;
  patched_regression: CommandOutcome | null;
  gate: GateDecision | null;
  created_at: string | null;
}

export interface EvidenceResponse {
  finding_id: string;
  run_id: string;
  finding_key: string;
  rule_id: string;
  state: FindingState;
  verified: boolean;
  latest: EvidenceAttempt | null;
  attempts: EvidenceAttempt[];
}

export interface ReverifyResponse {
  finding_id: string;
  run_id: string;
  status: string;
  state: FindingState;
  message: string;
}

export interface LogEvent {
  id: number;
  run_id: string;
  event: string;
  level: string;
  message: string;
  data: Record<string, unknown> | null;
  created_at: string | null;
}
