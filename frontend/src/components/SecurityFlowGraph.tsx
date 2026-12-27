import type { AgentProfile, TaskStateResponse } from "../api/client";

type NodeVisualState = "idle" | "active" | "verified" | "blocked" | "recovering" | "locked";

interface Props {
  taskState: TaskStateResponse | null;
  agents: AgentProfile[];
}

const STATE_STYLE: Record<
  NodeVisualState,
  { fill: string; stroke: string; label: string; text: string; badgeBg: string }
> = {
  idle: {
    fill: "#0F172A",
    stroke: "#334155",
    label: "READY",
    text: "#94A3B8",
    badgeBg: "#1E293B",
  },
  active: {
    fill: "#172554",
    stroke: "#F59E0B",
    label: "IN FLIGHT",
    text: "#FDE68A",
    badgeBg: "#78350F",
  },
  verified: {
    fill: "#052E16",
    stroke: "#10B981",
    label: "VERIFIED ✓",
    text: "#6EE7B7",
    badgeBg: "#064E3B",
  },
  blocked: {
    fill: "#450A0A",
    stroke: "#EF4444",
    label: "BLOCKED",
    text: "#FCA5A5",
    badgeBg: "#7F1D1D",
  },
  recovering: {
    fill: "#083344",
    stroke: "#06B6D4",
    label: "FAILOVER ✓",
    text: "#67E8F9",
    badgeBg: "#164E63",
  },
  locked: {
    fill: "#1E1B18",
    stroke: "#7F1D1D",
    label: "REVOKED",
    text: "#FDA4AF",
    badgeBg: "#450A0A",
  },
};

export function SecurityFlowGraph({ taskState, agents }: Props) {
  const status = taskState?.task.status || "IDLE";
  const tickets = taskState?.delegation_tickets || [];
  const failovers = taskState?.failover_events || [];
  const hasFailover = failovers.length > 0;
  const isPoisonPill = status === "POISON_PILL_ESCALATED";

  const planner = agents.find((a) => a.handle === "planner-alpha");
  const ancestorRevoked =
    planner?.status === "REVOKED" ||
    tickets.some((t) => t.revoked) ||
    status === "ABORTED_BY_HUMAN";

  const hop0 = tickets.find((t) => t.depth === 0);
  const hop1Researcher = tickets.find((t) =>
    (t.allowed_scopes || [t.allowed_scope]).some((s) => s.includes("research")),
  );
  const hop1Auditor = tickets.find((t) =>
    (t.allowed_scopes || [t.allowed_scope]).some((s) => s.includes("audit")),
  );

  const primaryHandle = hasFailover
    ? failovers[0].failed_agent
    : agents.find((a) => a.id === hop1Researcher?.assignee_id)?.handle ||
      taskState?.discovery_receipts.find((r) => r.role === "researcher")?.candidates[0]?.handle ||
      "researcher-beta";

  const backupHandle = hasFailover ? failovers[0].replacement_agent : "researcher-delta";
  const backupAgent = agents.find((a) => a.handle === backupHandle);

  const operatorState: NodeVisualState = status === "IDLE" ? "idle" : "verified";

  let plannerState: NodeVisualState = "idle";
  if (ancestorRevoked && status !== "IDLE") {
    plannerState = planner?.status === "REVOKED" ? "blocked" : "verified";
  } else if (status === "PLANNING" || status === "DISCOVERING") {
    plannerState = "active";
  } else if (status !== "IDLE" && status !== "QUEUED") {
    plannerState = "verified";
  }

  let primaryState: NodeVisualState = "idle";
  if (hasFailover || isPoisonPill || status === "FAILED") {
    primaryState = "blocked";
  } else if (ancestorRevoked && status !== "IDLE") {
    primaryState = "locked";
  } else if (status === "RESEARCHING") {
    primaryState = "active";
  } else if (status === "AUDITING" || status === "COMMITTED") {
    primaryState = "verified";
  }

  let backupState: NodeVisualState = "idle";
  if (isPoisonPill) {
    backupState = backupAgent?.status === "ACTIVE" || backupAgent?.status === "PROBATION" ? "verified" : "idle";
  } else if (hasFailover) {
    backupState = status === "RESEARCHING" || status === "FAILOVER_RECOVERY" ? "active" : "recovering";
  }

  let auditorState: NodeVisualState = "idle";
  if (ancestorRevoked && status !== "IDLE") {
    auditorState = "locked";
  } else if (isPoisonPill || (status === "COMMITTED" && taskState?.audit?.prompt_injection_detected)) {
    auditorState = isPoisonPill ? "blocked" : "verified";
  } else if (status === "AUDITING") {
    auditorState = "active";
  } else if (status === "COMMITTED") {
    auditorState = "verified";
  }

  let witnessState: NodeVisualState = "idle";
  if (status === "COMMITTED") {
    witnessState = "verified";
  } else if (isPoisonPill || status === "ABORTED_BY_HUMAN" || status === "FAILED") {
    witnessState = "recovering";
  }

  const hop0Scope = hop0 ? (hop0.allowed_scopes || [hop0.allowed_scope]).join(",") : "plan,research,audit";
  const hop1ResScope = hop1Researcher
    ? (hop1Researcher.allowed_scopes || [hop1Researcher.allowed_scope]).join(",")
    : "research:submit";
  const hop1AudScope = hop1Auditor
    ? (hop1Auditor.allowed_scopes || [hop1Auditor.allowed_scope]).join(",")
    : "audit:submit";

  const nodes: Array<{
    id: string;
    x: number;
    y: number;
    title: string;
    sub: string;
    state: NodeVisualState;
    reason?: string;
  }> = [
    { id: "op", x: 16, y: 28, title: "Human Operator", sub: "Root Authority", state: operatorState },
    {
      id: "plan",
      x: 196,
      y: 28,
      title: "planner-alpha",
      sub: "Hop-0 Orchestrator",
      state: plannerState,
      reason: planner?.status === "REVOKED" ? "REVOKED" : undefined,
    },
    {
      id: "res",
      x: 376,
      y: 28,
      title: primaryHandle,
      sub: "Primary Worker",
      state: primaryState,
      reason: hasFailover
        ? failovers[0].reason.slice(0, 18)
        : isPoisonPill
          ? "POISON PILL"
          : undefined,
    },
    {
      id: "aud",
      x: 556,
      y: 28,
      title: "auditor-gamma",
      sub: "2-Stage Sandbox",
      state: auditorState,
      reason: isPoisonPill ? "BREAKER TRIPPED" : undefined,
    },
    {
      id: "wit",
      x: 736,
      y: 28,
      title: "Witness Notary",
      sub: "Ed25519 Bundle",
      state: witnessState,
      reason: status === "COMMITTED" ? "CHECKPOINTED" : undefined,
    },
  ];

  const backupStyle = STATE_STYLE[backupState];

  return (
    <div className="rounded-xl bg-[#0B1120] border border-[#334155] p-3 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2">
          <span className="font-semibold text-[#CBD5E1]">
            Live Security-Ops Pipeline &amp; Attenuation Flow
          </span>
          {taskState?.task.root_intent_hash && (
            <span className="font-mono px-1.5 py-0.5 rounded bg-[#1E293B] border border-[#334155] text-[#22D3EE]">
              Intent:{taskState.task.root_intent_hash.slice(0, 10)}...
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#94A3B8]">
          {hasFailover && <span className="text-[#67E8F9]">SELF-HEALING FAILOVER ACTIVE</span>}
          {isPoisonPill && (
            <span className="text-[#FBBF24] font-semibold">
              CIRCUIT BREAKER: Backup {backupHandle} PROTECTED
            </span>
          )}
          {ancestorRevoked && status !== "IDLE" && (
            <span className="text-[#FCA5A5] font-semibold">CASCADING KILL: ANCESTOR_REVOKED</span>
          )}
        </div>
      </div>

      <div className="w-full overflow-x-auto">
        <svg
          viewBox="0 0 905 205"
          role="img"
          aria-label="Live VeriGuild delegation, failover, and security pipeline graph"
          className="w-full min-w-[720px] h-auto"
        >
          <defs>
            <marker id="arrow-slate" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
              <polygon points="0 0, 8 3, 0 6" fill="#64748B" />
            </marker>
            <marker id="arrow-cyan" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
              <polygon points="0 0, 8 3, 0 6" fill="#22D3EE" />
            </marker>
            <marker id="arrow-red" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
              <polygon points="0 0, 8 3, 0 6" fill="#EF4444" />
            </marker>
          </defs>

          {/* Main Hop Edges */}
          <line x1="164" y1="62" x2="194" y2="62" stroke="#64748B" strokeWidth="2" markerEnd="url(#arrow-slate)" />
          <text x="179" y="20" textAnchor="middle" fill="#93C5FD" fontSize="9" fontFamily="monospace">
            {hop0Scope.slice(0, 18)}
          </text>

          <line
            x1="344"
            y1="62"
            x2="374"
            y2="62"
            stroke={ancestorRevoked && status !== "IDLE" ? "#EF4444" : "#64748B"}
            strokeWidth="2"
            strokeDasharray={ancestorRevoked && status !== "IDLE" ? "4 3" : undefined}
            markerEnd={ancestorRevoked && status !== "IDLE" ? "url(#arrow-red)" : "url(#arrow-slate)"}
          />
          <text x="359" y="20" textAnchor="middle" fill="#67E8F9" fontSize="9" fontFamily="monospace">
            {hop1ResScope}
          </text>

          <line x1="524" y1="62" x2="554" y2="62" stroke="#64748B" strokeWidth="2" markerEnd="url(#arrow-slate)" />
          <text x="539" y="20" textAnchor="middle" fill="#67E8F9" fontSize="9" fontFamily="monospace">
            {hop1AudScope}
          </text>

          <line x1="704" y1="62" x2="734" y2="62" stroke="#64748B" strokeWidth="2" markerEnd="url(#arrow-slate)" />
          <text x="719" y="20" textAnchor="middle" fill="#A7F3D0" fontSize="9" fontFamily="monospace">
            sign
          </text>

          {/* Failover Branch Arcs */}
          <path
            d="M 270 96 C 270 158, 325 162, 374 162"
            fill="none"
            stroke={hasFailover ? "#22D3EE" : "#334155"}
            strokeWidth={hasFailover ? "2.5" : "1.5"}
            strokeDasharray="5 4"
            markerEnd={hasFailover ? "url(#arrow-cyan)" : "url(#arrow-slate)"}
          >
            {hasFailover && (
              <animate attributeName="stroke-dashoffset" from="18" to="0" dur="1.2s" repeatCount="indefinite" />
            )}
          </path>
          <path
            d="M 524 162 C 578 162, 628 158, 628 96"
            fill="none"
            stroke={hasFailover ? "#22D3EE" : "#334155"}
            strokeWidth={hasFailover ? "2.5" : "1.5"}
            strokeDasharray="5 4"
            markerEnd={hasFailover ? "url(#arrow-cyan)" : "url(#arrow-slate)"}
          />

          {/* Main 5 Pipeline Nodes */}
          {nodes.map((node) => {
            const st = STATE_STYLE[node.state];
            return (
              <g key={node.id} transform={`translate(${node.x}, ${node.y})`}>
                <rect
                  width="148"
                  height="68"
                  rx="10"
                  fill={st.fill}
                  stroke={st.stroke}
                  strokeWidth={node.state === "active" ? "2.5" : "1.75"}
                >
                  {node.state === "active" && (
                    <animate attributeName="stroke-opacity" values="1;0.35;1" dur="1.1s" repeatCount="indefinite" />
                  )}
                </rect>
                <rect x="8" y="8" width="76" height="15" rx="4" fill={st.badgeBg} />
                <text x="46" y="18.5" textAnchor="middle" fill={st.text} fontSize="8.5" fontFamily="monospace" fontWeight="bold">
                  {node.reason || st.label}
                </text>
                <text x="10" y="39" fill="#F8FAFC" fontSize="11.5" fontWeight="bold" fontFamily="sans-serif">
                  {node.title.slice(0, 19)}
                </text>
                <text x="10" y="56" fill="#94A3B8" fontSize="9.5" fontFamily="monospace">
                  {node.sub}
                </text>
                {node.id === "plan" && planner?.status === "REVOKED" && (
                  <line x1="6" y1="62" x2="142" y2="6" stroke="#EF4444" strokeWidth="2.5" />
                )}
              </g>
            );
          })}

          {/* Backup Worker Node */}
          <g transform="translate(376, 128)">
            <rect
              width="148"
              height="66"
              rx="10"
              fill={backupStyle.fill}
              stroke={backupStyle.stroke}
              strokeWidth={hasFailover || isPoisonPill ? "2.25" : "1.5"}
            />
            <rect x="8" y="8" width="112" height="15" rx="4" fill={backupStyle.badgeBg} />
            <text x="64" y="18.5" textAnchor="middle" fill={backupStyle.text} fontSize="8.5" fontFamily="monospace" fontWeight="bold">
              {isPoisonPill ? "ACTIVE (PROTECTED)" : hasFailover ? "FAILOVER ACTIVE ✓" : "BACKUP READY"}
            </text>
            <text x="10" y="39" fill="#F8FAFC" fontSize="11.5" fontWeight="bold" fontFamily="sans-serif">
              {backupHandle}
            </text>
            <text x="10" y="55" fill="#94A3B8" fontSize="9.5" fontFamily="monospace">
              Self-Healing Standby
            </text>
          </g>
        </svg>
      </div>
    </div>
  );
}
