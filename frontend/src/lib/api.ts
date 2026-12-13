/*
  The API client.

  Every type here is transcribed from contracts/api.md. That is deliberate: if
  the backend drifts from the contract, the mismatch shows up as a TypeScript
  error in the screen that uses it, rather than as a blank panel at demo time.

  One request helper, one place that knows about the token, one place that turns
  the contract's error shape into something a screen can show a person.
*/

const BASE = import.meta.env.VITE_API_BASE ?? "/api";

export type Severity = "critical" | "high" | "medium" | "low";
export type Provider = "aws" | "azure" | "gcp";
export type Mode = "live" | "demo";
export type Category = "threat" | "rbac" | "policy";
export type FindingStatus = "open" | "acknowledged" | "remediated";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: "security_analyst" | "admin" | "viewer";
  has_connections: boolean;
}

export interface Finding {
  id: string;
  provider: Provider;
  mode: Mode;
  resource_type: string;
  resource_id: string;
  category: Category;
  severity: Severity;
  title: string;
  description: string;
  recommendation: string;
  status: FindingStatus;
  created_at: string;
}

export interface FindingDetail {
  finding: Finding;
  evidence: { label: string; value: string }[];
  blast_radius: { affected_resources: number; affected_identities: number; notes: string };
  related_finding_ids: string[];
  remediation_available: boolean;
}

export interface Connection {
  id: string;
  provider: Provider;
  mode: Mode;
  display_name: string;
  account_ref: string;
  status: "connected" | "scanning" | "error" | "disconnected";
  last_scan_at: string | null;
  resource_count: number;
  error_message: string | null;
}

export type StepStatus = "pending" | "running" | "complete" | "error";

export interface Scan {
  scan_id: string;
  status: "running" | "complete" | "error";
  started_at: string;
  completed_at: string | null;
  progress: number;
  current_step: string;
  steps: { key: string; label: string; status: StepStatus }[];
  findings_count: number;
  errors?: string[];
}

export interface DashboardSummary {
  posture_score: number;
  posture_delta: number;
  open_findings: number;
  severity_counts: Record<Severity, number>;
  provider_counts: Partial<Record<Provider, number>>;
  resources_monitored: number;
  last_scan_at: string | null;
  top_findings: Finding[];
  trend: { date: string; score: number; open_findings: number }[];
}

export interface PolicyMapping {
  aws_action: string;
  azure_action: string;
  gcp_action: string;
  category: string;
  risk_level: Severity;
}

export interface RbacEntity {
  id: string;
  entity_name: string;
  entity_type: "user" | "role" | "group" | "service_principal" | "service_account";
  provider: Provider;
  mode: Mode;
  permissions: string[];
  unused_days: number | null;
  mfa_enabled: boolean | null;
  over_privileged: boolean;
}

/** AWS steps carry the exact API call; Azure and GCP steps carry only the
    plain-language description, because their SDK calls aren't data-shaped. */
export interface ExecutionStep {
  service?: string;
  operation?: string;
  params?: Record<string, unknown>;
  describes: string;
}

/** A change CLARA actually made to a live account. Sandbox-mode approvals do not
    appear here — they never touched anyone's infrastructure. */
export interface Execution {
  id: string;
  finding_id: string;
  title: string;
  provider: Provider;
  account_ref: string;
  steps: ExecutionStep[];
  applied_by: string;
  applied_at: string;
  rolled_back_at: string | null;
  rolled_back_by: string | null;
  reversible: boolean;
}

export interface ReportSummary {
  generated_at: string;
  period: { from: string; to: string };
  scans_run: number;
  findings_opened: number;
  findings_remediated: number;
  posture_start: number;
  posture_end: number;
  by_provider: Partial<Record<Provider, { opened: number; remediated: number }>>;
}

/** What this deployment has turned on. Deliberately carries no secret — the
    phrasing layer reports whether a key is present, never what it is. */
export interface DeploymentSettings {
  user: User;
  deployment: {
    database: string;
    aws_region: string;
    azure_mode: string;
    gcp_mode: string;
    phrasing: {
      provider: string;
      model: string | null;
      key_configured: boolean;
      active: boolean;
      timeout_seconds: number;
      /** Gemini only: how many keys rotate, and how many are sitting out a
          quota or invalid-key failure right now. Never the keys themselves. */
      keys_configured?: number;
      keys_resting?: number;
    };
  };
  connections: { total: number; live: number; demo: number };
}

export interface RemediationAction {
  id: string;
  finding_id: string;
  title: string;
  provider: Provider;
  mode: Mode;
  risk: Severity;
  status: "pending" | "approved" | "executed" | "rejected" | "failed";
  plan: string[];
  reversible: boolean;
  created_at: string;
}

export interface ComplianceCheck {
  id: string;
  name: string;
  passed: boolean;
  severity: Severity;
  passed_assets: number;
  total_assets: number;
  failing_findings: string[];
}

export interface ComplianceResults {
  overall_score: number;
  frameworks: {
    key: string;
    name: string;
    score: number;
    passed: number;
    failed: number;
    checks: ComplianceCheck[];
  }[];
  coverage_note: string;
}

export interface AuditEntry {
  id: string;
  actor: string;
  action: string;
  target: string | null;
  outcome: string;
  detail: string | null;
  created_at: string;
}

export interface ChatAnswer {
  conversation_id: string;
  reply: string;
  agent: string;
  cited_finding_ids: string[];
  created_at: string;
}

/** The contract's error shape, carried to whatever screen made the call. */
export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly field?: string;

  constructor(code: string, message: string, status: number, field?: string) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
    this.field = field;
  }
}

let token: string | null = null;
export function setToken(value: string | null) {
  token = value;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  let response: Response;
  try {
    response = await fetch(BASE + path, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...init.headers,
      },
    });
  } catch {
    // A dead backend is the most common failure in development, so it gets a
    // message that says what to do rather than "Failed to fetch".
    throw new ApiError("unreachable", "Can't reach the CLARA API. Is the backend running?", 0);
  }

  if (response.status === 204) return undefined as T;

  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const error = body?.error;
    throw new ApiError(
      error?.code ?? "server_error",
      error?.message ?? "Something went wrong on our side.",
      response.status,
      error?.field,
    );
  }
  return body as T;
}

const get = <T>(path: string) => request<T>(path);
const post = <T>(path: string, body?: unknown) =>
  request<T>(path, { method: "POST", body: JSON.stringify(body ?? {}) });
const del = <T>(path: string) => request<T>(path, { method: "DELETE" });

function query(params: Record<string, string | number | undefined>) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "" && value !== "all") search.set(key, String(value));
  }
  const s = search.toString();
  return s ? `?${s}` : "";
}

export const api = {
  login: (email: string, password: string) =>
    post<{ access_token: string; user: User }>("/auth/login", { email, password }),
  register: (email: string, password: string, full_name?: string) =>
    post<{ access_token: string; user: User }>("/auth/register", { email, password, full_name }),
  me: () => get<User>("/auth/me"),

  connections: () => get<{ connections: Connection[] }>("/connections"),
  addConnection: (body: {
    provider: Provider;
    mode: Mode;
    display_name: string;
    account_ref: string;
    role_arn?: string;
    region?: string;
  }) => post<Connection>("/connections", body),
  removeConnection: (id: string) => del<{ deleted: boolean }>(`/connections/${id}`),

  startScan: () => post<Scan>("/scans"),
  scan: (id: string) => get<Scan>(`/scans/${id}`),

  dashboard: () => get<DashboardSummary>("/dashboard/summary"),

  findings: (filters: { severity?: string; provider?: string; q?: string; status?: string } = {}) =>
    get<{ findings: Finding[]; total: number }>(`/findings${query(filters)}`),
  finding: (id: string) => get<FindingDetail>(`/findings/${id}`),
  setFindingStatus: (id: string, status: FindingStatus) =>
    post<Finding>(`/findings/${id}/status`, { status }),

  policyMappings: () => get<{ mappings: PolicyMapping[] }>("/policies/mappings"),
  rbacEntities: () => get<{ entities: RbacEntity[] }>("/rbac/entities"),

  remediationActions: () => get<{ actions: RemediationAction[] }>("/remediation/actions"),
  approve: (id: string, dry_run: boolean) =>
    post<{ action_id: string; status: string; simulated: boolean; result: string }>(
      `/remediation/actions/${id}/approve`,
      { dry_run },
    ),
  reject: (id: string) => post<RemediationAction>(`/remediation/actions/${id}/reject`),

  /** Back to the committed seed: clears every sandbox fix and re-scans. Live
      accounts are never touched. */
  resetSandbox: () =>
    post<{ reset: boolean; changes_cleared: number; findings_count: number; posture_score: number }>(
      "/demo/reset",
    ),

  executions: () => get<{ executions: Execution[] }>("/remediation/executions"),
  rollback: (id: string) =>
    post<{ execution_id: string; rolled_back: boolean; restored?: string }>(
      `/remediation/executions/${id}/rollback`,
    ),

  compliance: () => get<ComplianceResults>("/compliance/results"),
  audit: () => get<{ entries: AuditEntry[]; total: number }>("/audit"),
  reports: () => get<ReportSummary>("/reports/summary"),
  settings: () => get<DeploymentSettings>("/settings"),

  chat: (message: string, conversation_id?: string) =>
    post<ChatAnswer>("/chat", { message, conversation_id }),
};
