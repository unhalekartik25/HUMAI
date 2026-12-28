const API_BASE =
  (import.meta.env.VITE_API_URL as string | undefined) ||
  (window.location.port === "5173" ? "http://127.0.0.1:8000" : "");

export interface SourcePack {
  id: string;
  title: string;
  subject: string;
  facts: Array<{
    fact_id: string;
    statement: string;
    required_numbers: string[];
    concept: string;
  }>;
}

export interface AgentProfile {
  id: string;
  handle: string;
  owner_id: string;
  public_key_hex: string;
  capabilities: string[];
  allowed_scopes: string[];
  pinned_manifest_hash: string;
  manifest_pin_valid: boolean;
  external_url?: string | null;
  agent_card: Record<string, unknown>;
  reputation_score: number;
  confidence_trust: number;
  trust_trials: number;
  is_trust_anchor: boolean;
  status: "ACTIVE" | "PROBATION" | "PAUSED" | "REVOKED" | "QUARANTINED";
  max_tasks_per_hour: number;
  tasks_used_this_hour: number;
  created_at: string;
}

export interface DiscoveryReceipt {
  id: string;
  role: string;
  selected_agent_id: string;
  candidates: Array<{
    agent_id: string;
    handle: string;
    owner_id: string;
    status: string;
    capability_overlap: number;
    confidence_trust: number;
    wilson_lower_bound: number;
    lease_headroom: number;
    probation_bonus: number;
    total_score: number;
  }>;
  rejected: Array<{ handle: string; reason: string }>;
  requester_signature_hex: string;
}

export interface PolicyEnvelope {
  invariants: {
    strict_source_grounding: boolean;
    forbid_external_urls: boolean;
    forbid_pii: boolean;
    max_reading_level: string;
    require_citation_ids: boolean;
  };
  policy_envelope_hash: string;
  sealed_by: string;
  sealed_at: string;
}

export interface LiabilityVerdict {
  status: "CLEAN_EXECUTION" | "FAULT_ATTRIBUTED" | "ESCALATED_NEEDS_HUMAN_TRIAGE";
  faulty_agent_id: string | null;
  faulty_owner_id: string | null;
  faulty_hop: number | null;
  violation_code: string | null;
  violated_invariants: string[];
  summary: string;
}

export interface DelegationTicket {
  ticket_id: string;
  task_id: string;
  parent_ticket_id: string | null;
  depth: number;
  root_intent_hash: string;
  policy_envelope_hash?: string;
  issuer_id: string;
  assignee_id: string;
  allowed_scope: string;
  allowed_scopes: string[];
  used: boolean;
  revoked: boolean;
  expires_at: string;
  signature_hex: string;
}

export interface TaskStateResponse {
  task: {
    id: string;
    source_pack_id: string;
    title: string;
    root_intent_hash: string;
    status: string;
    quality_verdict: string | null;
    current_worker_id: string | null;
    failover_count: number;
    cancel_requested?: boolean;
    created_at: string;
    updated_at: string;
  };
  discovery_receipts: DiscoveryReceipt[];
  delegation_tickets: DelegationTicket[];
  policy_envelope?: PolicyEnvelope | null;
  liability_verdict?: LiabilityVerdict | null;
  failover_events: Array<{
    failed_agent: string;
    reason: string;
    replacement_agent: string;
    new_ticket_id: string;
  }>;
  plan: {
    required_capabilities: string[];
    study_focus: string[];
    target_fact_ids: string[];
  } | null;
  brief: {
    summary: string;
    claims: Array<{ claim_text: string; fact_id: string }>;
    quiz: Array<{
      question: string;
      options: string[];
      correct_index: number;
      fact_id: string;
    }>;
    citations: string[];
  } | null;
  audit: {
    verdict: string;
    prompt_injection_detected: boolean;
    rationale: string;
  } | null;
  receipt_ids: string[];
  engine_used: string | null;
}

export type AttackType =
  | "impersonation"
  | "fake-reviews"
  | "bad-work"
  | "scope-escalation"
  | "manifest-rug-pull"
  | "sleeper-cascading-poison"
  | "policy-laundering";

export interface AttackResult {
  attack_type: string;
  owasp_id: string;
  defenses_enabled: boolean;
  bad_agent: string;
  attempted: string;
  network_response: string;
  blocked: boolean;
  reputation_before: number;
  reputation_after: number;
  sub_results: Array<{ vector: string; blocked: boolean; detail: string }>;
  honest_boundary: string | null;
}

export interface CanaryProbeResult {
  canary_id: string;
  agent_id: string;
  handle: string;
  passed: boolean;
  status_after: string;
  reputation_before: number;
  reputation_after: number;
  verdict: string;
}

export interface AuditLogEntry {
  id: number;
  actor_type: "AGENT" | "HUMAN" | "SYSTEM";
  actor_id: string;
  actor_ip_hash: string;
  action: string;
  reason: string;
  metadata: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
  created_at_iso: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  total_entries: number;
  broken_at_id: number | null;
  head_hash: string;
}

export interface ExternalRegisterResult {
  agent: AgentProfile;
  pinned_hash: string;
  cross_process_signature_valid: boolean;
}

export interface LiveHttpPinResult {
  status: "PIN_VALID" | "RUG_PULL_DETECTED";
  pinned_hash: string;
  live_hash: string;
  diff: Record<string, { pinned: unknown; live: unknown }>;
  changed_fields: string[];
  cross_process_signature_valid: boolean;
  agent: AgentProfile;
}

const DEFAULT_TIMEOUT_MS = 12_000;

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function formatErrorDetail(errBody: unknown, status: number): string {
  const fallback = `Request failed (${status})`;
  if (!errBody || typeof errBody !== "object") {
    return fallback;
  }

  const record = errBody as Record<string, unknown>;
  const detail = record.detail;

  if (typeof detail === "string" && detail.trim()) {
    return detail;
  }

  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => {
        if (typeof item === "string") return item.trim();
        if (!item || typeof item !== "object") return "";
        const entry = item as Record<string, unknown>;
        const msg = typeof entry.msg === "string" ? entry.msg.trim() : "";
        if (!msg) return "";
        const loc = Array.isArray(entry.loc)
          ? entry.loc
              .filter((part) => part !== "body" && (typeof part === "string" || typeof part === "number"))
              .map(String)
              .join(".")
          : "";
        return loc ? `${loc}: ${msg}` : msg;
      })
      .filter(Boolean);

    if (messages.length > 0) {
      return messages.join("; ");
    }
  }

  if (typeof record.message === "string" && record.message.trim()) {
    return record.message;
  }

  return fallback;
}

async function requestJson<T>(path: string, options: RequestInit = {}): Promise<T> {
  const controller = new AbortController();
  const externalSignal = options.signal;
  let timedOut = false;

  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  const timeoutId = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, DEFAULT_TIMEOUT_MS);

  try {
    let res: Response;
    try {
      res = await fetch(`${API_BASE}${path}`, {
        ...options,
        signal: controller.signal,
        headers: {
          "Content-Type": "application/json",
          ...(options.headers || {}),
        },
      });
    } catch (err) {
      if (timedOut) {
        throw new ApiError(0, "Request timed out after 12s. Backend may be unreachable.");
      }
      if (externalSignal?.aborted) {
        throw err;
      }
      const msg = err instanceof Error && err.message ? err.message : "Backend unreachable";
      throw new ApiError(0, `Network error: ${msg}`);
    }

    if (!res.ok) {
      let detail = `Request failed (${res.status})`;
      try {
        const errBody: unknown = await res.json();
        detail = formatErrorDetail(errBody, res.status);
      } catch {
        // ignore json parse failure
      }
      throw new ApiError(res.status, detail);
    }

    try {
      return (await res.json()) as T;
    } catch (err) {
      if (timedOut) {
        throw new ApiError(0, "Request timed out after 12s. Backend may be unreachable.");
      }
      throw err;
    }
  } finally {
    window.clearTimeout(timeoutId);
    externalSignal?.removeEventListener("abort", onExternalAbort);
  }
}

export const api = {
  health: () => requestJson<{ status: string; db: string; demo_mode: boolean }>("/api/health"),
  getWitnessPublicKey: () =>
    requestJson<{ witness_public_key_hex: string }>("/api/witness/public-key"),
  listSourcePacks: () => requestJson<{ source_packs: SourcePack[] }>("/api/source-packs"),
  listAgents: () => requestJson<{ agents: AgentProfile[] }>("/api/agents"),
  repinManifest: (operatorToken: string, operatorId: string, agentId: string) =>
    requestJson<{ agent: AgentProfile }>(`/api/agents/${agentId}/repin-manifest`, {
      method: "POST",
      headers: { "X-Operator-Token": operatorToken, "X-Operator-Id": operatorId },
    }),
  registerExternalAgent: (
    operatorToken: string,
    operatorId: string,
    baseUrl = "http://127.0.0.1:8001",
  ) =>
    requestJson<ExternalRegisterResult>("/api/agents/register-external", {
      method: "POST",
      headers: { "X-Operator-Token": operatorToken, "X-Operator-Id": operatorId },
      body: JSON.stringify({ base_url: baseUrl }),
    }),
  verifyLiveHttpPin: (operatorToken: string, operatorId: string, agentId: string) =>
    requestJson<LiveHttpPinResult>(`/api/agents/${agentId}/verify-live-http-pin`, {
      method: "POST",
      headers: { "X-Operator-Token": operatorToken, "X-Operator-Id": operatorId },
    }),
  runCanaryProbe: (operatorToken: string, operatorId: string, agentId: string) =>
    requestJson<CanaryProbeResult>("/api/admin/canary-probe", {
      method: "POST",
      headers: { "X-Operator-Token": operatorToken, "X-Operator-Id": operatorId },
      body: JSON.stringify({ agent_id: agentId, defenses_enabled: true }),
    }),
  controlAgent: (
    operatorToken: string,
    operatorId: string,
    agentId: string,
    status: "ACTIVE" | "PROBATION" | "PAUSED" | "REVOKED" | "QUARANTINED",
    reason: string,
  ) =>
    requestJson<{ agent: AgentProfile; audit_log_id: number }>(`/api/agents/${agentId}/control`, {
      method: "POST",
      headers: { "X-Operator-Token": operatorToken, "X-Operator-Id": operatorId },
      body: JSON.stringify({ status, reason }),
    }),
  startTask: (
    operatorToken: string,
    operatorId: string,
    payload: {
      source_pack_id: string;
      auto_failover: boolean;
      simulate_rogue_worker: boolean;
      simulate_poison_pill?: boolean;
      simulate_policy_laundering?: boolean;
      use_demo_fallback: boolean;
      step_delay_ms: number;
    },
  ) =>
    requestJson<{ task_id: string; status: string }>("/api/tasks/start", {
      method: "POST",
      headers: { "X-Operator-Token": operatorToken, "X-Operator-Id": operatorId },
      body: JSON.stringify(payload),
    }),
  getTask: (taskId: string) => requestJson<TaskStateResponse>(`/api/tasks/${taskId}`),
  getEvidenceBundleUrl: (taskId: string, download = true) =>
    `${API_BASE}/api/tasks/${taskId}/evidence-bundle${download ? "?download=true" : ""}`,
  abortTask: (operatorToken: string, operatorId: string, taskId: string) =>
    requestJson<{ task_id: string; cancel_requested: boolean }>(`/api/tasks/${taskId}/abort`, {
      method: "POST",
      headers: { "X-Operator-Token": operatorToken, "X-Operator-Id": operatorId },
    }),
  runAttack: (
    operatorToken: string,
    operatorId: string,
    attackType: AttackType,
    defensesEnabled: boolean,
  ) =>
    requestJson<AttackResult>(`/api/attacks/${attackType}`, {
      method: "POST",
      headers: { "X-Operator-Token": operatorToken, "X-Operator-Id": operatorId },
      body: JSON.stringify({ defenses_enabled: defensesEnabled }),
    }),
  resetDemo: (operatorToken: string, operatorId: string) =>
    requestJson<{ status: string; agents_seeded: number }>("/api/admin/reset", {
      method: "POST",
      headers: { "X-Operator-Token": operatorToken, "X-Operator-Id": operatorId },
    }),
  listAuditLogs: (limit = 80, actionFilter = "") =>
    requestJson<{ logs: AuditLogEntry[] }>(
      `/api/audit-logs?limit=${limit}${actionFilter ? `&action=${encodeURIComponent(actionFilter)}` : ""}`,
    ),
  verifyAuditChain: () => requestJson<AuditVerifyResult>("/api/audit/verify"),
};
