import type {
  EvidenceResponse,
  FindingsResponse,
  ReverifyResponse,
  Run,
} from "./types";

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(init?.headers ?? {}),
      },
    });
  } catch {
    throw new ApiError(
      "Cannot reach the Redline API. Check that the API server is running.",
      0,
    );
  }

  if (!response.ok) {
    let detail = `Request failed with status ${response.status}.`;
    try {
      const body = (await response.json()) as { detail?: unknown };
      if (typeof body.detail === "string") {
        detail = body.detail;
      }
    } catch {
      // Keep the status-based message when the body is not JSON.
    }
    throw new ApiError(detail, response.status);
  }

  return (await response.json()) as T;
}

export function createRun(targetPath?: string): Promise<Run> {
  const body = targetPath ? { target_path: targetPath } : {};
  return request<Run>("/api/runs", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export function getRun(runId: string): Promise<Run> {
  return request<Run>(`/api/runs/${encodeURIComponent(runId)}`);
}

export function getRunFindings(runId: string): Promise<FindingsResponse> {
  return request<FindingsResponse>(
    `/api/runs/${encodeURIComponent(runId)}/findings`,
  );
}

export function getFindingEvidence(
  findingId: string,
): Promise<EvidenceResponse> {
  return request<EvidenceResponse>(
    `/api/findings/${encodeURIComponent(findingId)}/evidence`,
  );
}

export function reverifyFinding(
  findingId: string,
): Promise<ReverifyResponse> {
  return request<ReverifyResponse>(
    `/api/findings/${encodeURIComponent(findingId)}/reverify`,
    { method: "POST" },
  );
}

export const LOG_EVENT_NAMES = [
  "run.started",
  "endpoint.mapped",
  "finding.hypothesized",
  "analysis.completed",
  "verification.started",
  "finding.verified",
  "finding.updated",
  "finding.verification_failed",
  "finding.reverified",
  "reverify.started",
  "run.completed",
  "run.failed",
] as const;
