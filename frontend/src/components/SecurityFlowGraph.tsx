import type { AgentProfile, TaskStateResponse } from "../api/client";

type NodeVisualState = "idle" | "active" | "verified" | "blocked" | "recovering" | "locked" | "shield";

interface Props {
  taskState: TaskStateResponse | null;
  agents: AgentProfile[];
}

const STATE_STYLE: Record<
  NodeVisualState,
  { fill: string; stroke: string; label: string; text: string; badgeBg: string }
> = {
  idle: {
    fill: "#20201E",
    stroke: "#32322F",
    label: "READY",
    text: "#9E9D96",
    badgeBg: "#282825",
  },
  active: {
    fill: "#20201E",
    stroke: "#D97757",
    label: "IN FLIGHT",
    text: "#E8B09A",
    badgeBg: "#3E281F",
  },
  verified: {
    fill: "#20201E",
    stroke: "#7EB396",
    label: "VERIFIED ✓",
    text: "#B8D0C6",
    badgeBg: "#1E362D",
  },
  blocked: {
    fill: "#20201E",
    stroke: "#E3746B",
    label: "BLOCKED",
    text: "#F0ABA5",
    badgeBg: "#3D2220",
  },
  recovering: {
    fill: "#20201E",
    stroke: "#7CA3BE",
    label: "FAILOVER ✓",
    text: "#C5D2DA",
    badgeBg: "#23333D",
  },
  locked: {
    fill: "#20201E",
    stroke: "#E3746B",
    label: "REVOKED",
    text: "#E3746B",
    badgeBg: "#331D1B",
  },
  shield: {
    fill: "#20201E",
    stroke: "#E5B869",
    label: "BREAKER",
    text: "#E5B869",
    badgeBg: "#3A301D",
  },
};

export function SecurityFlowGraph({ taskState, agents }: Props) {
  const status = taskState?.task.status || "IDLE";
  const tickets = taskState?.delegation_tickets || [];
  const failovers = taskState?.failover_events || [];
  const hasFailover = failovers.length > 0;
  const isPoisonPill = status === "POISON_PILL_ESCALATED";
  const isPolicyLaundering =
    taskState?.task.quality_verdict === "POLICY_LAUNDERING_DETECTED" ||
    taskState?.liability_verdict?.violation_code === "POLICY_LAUNDERING_DETECTED";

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
  if (isPolicyLaundering) {
    plannerState = "blocked";
  } else if (ancestorRevoked && status !== "IDLE") {
    plannerState = planner?.status === "REVOKED" ? "blocked" : "verified";
  } else if (status === "PLANNING" || status === "DISCOVERING") {
    plannerState = "active";
  } else if (status !== "IDLE" && status !== "QUEUED") {
    plannerState = "verified";
  }

  let primaryState: NodeVisualState = "idle";
  if (hasFailover || isPoisonPill || (status === "FAILED" && !isPolicyLaundering)) {
    primaryState = "blocked";
  } else if ((ancestorRevoked || isPolicyLaundering) && status !== "IDLE") {
    primaryState = "locked";
  } else if (status === "RESEARCHING") {
    primaryState = "active";
  } else if (status === "AUDITING" || status === "COMMITTED") {
    primaryState = "verified";
  }

  let backupState: NodeVisualState = "idle";
  if (isPoisonPill) {
    backupState =
      backupAgent?.status === "ACTIVE" || backupAgent?.status === "PROBATION" ? "verified" : "idle";
  } else if (hasFailover) {
    backupState =
      status === "RESEARCHING" || status === "FAILOVER_RECOVERY" ? "active" : "recovering";
  }

  let auditorState: NodeVisualState = "idle";
  if (ancestorRevoked && status !== "IDLE") {
    auditorState = "locked";
  } else if (isPoisonPill) {
    auditorState = "shield";
  } else if (status === "COMMITTED" && taskState?.audit?.prompt_injection_detected) {
    auditorState = "verified";
  } else if (status === "AUDITING") {
    auditorState = "active";
  } else if (status === "COMMITTED") {
    auditorState = "verified";
  }

  let witnessState: NodeVisualState = "idle";
  if (status === "COMMITTED") {
    witnessState = "verified";
  } else if (isPoisonPill) {
    witnessState = "shield";
  } else if (status === "ABORTED_BY_HUMAN" || status === "FAILED") {
    witnessState = "recovering";
  }

  const hop0Scope = hop0
    ? (hop0.allowed_scopes || [hop0.allowed_scope]).join(",")
    : "plan,research,audit";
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
      reason: isPolicyLaundering
        ? "LAUNDERED"
        : planner?.status === "REVOKED"
          ? "REVOKED"
          : undefined,
    },
    {
      id: "res",
      x: 376,
      y: 28,
      title: primaryHandle,
      sub: "Primary Worker",
      state: primaryState,
      reason: hasFailover
        ? failovers[0].reason.slice(0, 17)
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
      reason: isPoisonPill ? "BREAKER SHIELD" : undefined,
    },
    {
      id: "wit",
      x: 736,
      y: 28,
      title: "Witness Notary",
      sub: "Flight Recorder",
      state: witnessState,
      reason: status === "COMMITTED" ? "CHECKPOINTED" : undefined,
    },
  ];

  const backupStyle = STATE_STYLE[backupState];

  return (
    <div className="rounded-2xl bg-[#161614] border border-[#2A2A27] p-4 space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-serif text-sm font-medium text-[#F5F4EF]">
            Live Security-Ops Pipeline &amp; Attenuation Flow
          </span>
          {taskState?.task.root_intent_hash && (
            <span className="font-mono px-2 py-0.5 rounded-full bg-[#20201E] border border-[#30302D] text-[#C5D2DA]">
              Intent:{taskState.task.root_intent_hash.slice(0, 10)}...
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#9E9D96]">
          {hasFailover && <span className="text-[#7CA3BE]">SELF-HEALING FAILOVER ACTIVE</span>}
          {isPoisonPill && (
            <span className="text-[#E5B869] font-semibold">
              CIRCUIT BREAKER: Backup {backupHandle} PROTECTED
            </span>
          )}
          {ancestorRevoked && status !== "IDLE" && (
            <span className="text-[#E3746B] font-semibold">CASCADING KILL: ANCESTOR_REVOKED</span>
          )}
          {isPolicyLaundering && (
            <span className="text-[#E3746B] font-semibold">POLICY LAUNDERING BLOCKED</span>
          )}
        </div>
      </div>

      <div className="w-full overflow-x-auto">
        <svg
          viewBox="0 0 905 205"
          role="img"
          aria-label="Live VeriGuild delegation, failover, and security pipeline graph"
          className="w-full min-w-[700px] h-auto"
        >
          <defs>
            <marker id="arrow-muted" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
              <polygon points="0 0, 8 3, 0 6" fill="#73726C" />
            </marker>
            <marker id="arrow-steel" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
              <polygon points="0 0, 8 3, 0 6" fill="#7CA3BE" />
            </marker>
            <marker id="arrow-crimson" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
              <polygon points="0 0, 8 3, 0 6" fill="#E3746B" />
            </marker>
          </defs>

          <line
            x1="164"
            y1="62"
            x2="194"
            y2="62"
            stroke="#595853"
            strokeWidth="1.75"
            markerEnd="url(#arrow-muted)"
          />
          <text x="179" y="20" textAnchor="middle" fill="#9E9D96" fontSize="8.5" fontFamily="monospace">
            {hop0Scope.slice(0, 18)}
          </text>

          <line
            x1="344"
            y1="62"
            x2="374"
            y2="62"
            stroke={(ancestorRevoked || isPolicyLaundering) && status !== "IDLE" ? "#E3746B" : "#595853"}
            strokeWidth="1.75"
            strokeDasharray={(ancestorRevoked || isPolicyLaundering) && status !== "IDLE" ? "4 3" : undefined}
            markerEnd={
              (ancestorRevoked || isPolicyLaundering) && status !== "IDLE"
                ? "url(#arrow-crimson)"
                : "url(#arrow-muted)"
            }
          />
          <text
            x="359"
            y={isPolicyLaundering ? 12 : 20}
            textAnchor="middle"
            fill={isPolicyLaundering ? "#E3746B" : "#C5D2DA"}
            fontSize="8.5"
            fontFamily="monospace"
          >
            {isPolicyLaundering ? "POLICY BLOCKED" : hop1ResScope}
          </text>

          <line
            x1="524"
            y1="62"
            x2="554"
            y2="62"
            stroke="#595853"
            strokeWidth="1.75"
            markerEnd="url(#arrow-muted)"
          />
          <text x="539" y="20" textAnchor="middle" fill="#C5D2DA" fontSize="8.5" fontFamily="monospace">
            {hop1AudScope}
          </text>

          <line
            x1="704"
            y1="62"
            x2="734"
            y2="62"
            stroke="#595853"
            strokeWidth="1.75"
            markerEnd="url(#arrow-muted)"
          />
          <text x="719" y="20" textAnchor="middle" fill="#B8D0C6" fontSize="8.5" fontFamily="monospace">
            seal
          </text>

          <path
            d="M 270 96 C 270 158, 325 162, 374 162"
            fill="none"
            stroke={hasFailover ? "#7CA3BE" : "#32322F"}
            strokeWidth={hasFailover ? "2.25" : "1.5"}
            strokeDasharray="5 4"
            markerEnd={hasFailover ? "url(#arrow-steel)" : "url(#arrow-muted)"}
          >
            {hasFailover && (
              <animate attributeName="stroke-dashoffset" from="18" to="0" dur="1.2s" repeatCount="indefinite" />
            )}
          </path>
          <path
            d="M 524 162 C 578 162, 628 158, 628 96"
            fill="none"
            stroke={hasFailover ? "#7CA3BE" : "#32322F"}
            strokeWidth={hasFailover ? "2.25" : "1.5"}
            strokeDasharray="5 4"
            markerEnd={hasFailover ? "url(#arrow-steel)" : "url(#arrow-muted)"}
          />

          {nodes.map((node) => {
            const st = STATE_STYLE[node.state];
            return (
              <g key={node.id} transform={`translate(${node.x}, ${node.y})`}>
                <rect
                  width="148"
                  height="68"
                  rx="12"
                  fill={st.fill}
                  stroke={st.stroke}
                  strokeWidth={node.state === "active" ? "2.25" : "1.5"}
                >
                  {node.state === "active" && (
                    <animate attributeName="stroke-opacity" values="1;0.35;1" dur="1.1s" repeatCount="indefinite" />
                  )}
                </rect>
                <rect x="8" y="8" width="84" height="15" rx="5" fill={st.badgeBg} />
                <text
                  x="50"
                  y="18.5"
                  textAnchor="middle"
                  fill={st.text}
                  fontSize="8.5"
                  fontFamily="monospace"
                  fontWeight="bold"
                >
                  {node.reason || st.label}
                </text>
                <text x="10" y="39" fill="#F5F4EF" fontSize="11.5" fontWeight="600" fontFamily="sans-serif">
                  {node.title.slice(0, 19)}
                </text>
                <text x="10" y="56" fill="#9E9D96" fontSize="9.5" fontFamily="monospace">
                  {node.sub}
                </text>
                {node.id === "plan" && planner?.status === "REVOKED" && (
                  <line x1="6" y1="62" x2="142" y2="6" stroke="#E3746B" strokeWidth="2.5" />
                )}
              </g>
            );
          })}

          <g transform="translate(376, 128)">
            <rect
              width="148"
              height="66"
              rx="12"
              fill={backupStyle.fill}
              stroke={backupStyle.stroke}
              strokeWidth={hasFailover || isPoisonPill ? "2" : "1.5"}
            />
            <rect x="8" y="8" width="114" height="15" rx="5" fill={backupStyle.badgeBg} />
            <text
              x="65"
              y="18.5"
              textAnchor="middle"
              fill={backupStyle.text}
              fontSize="8.5"
              fontFamily="monospace"
              fontWeight="bold"
            >
              {isPoisonPill ? "ACTIVE (PROTECTED)" : hasFailover ? "FAILOVER ACTIVE ✓" : "BACKUP READY"}
            </text>
            <text x="10" y="39" fill="#F5F4EF" fontSize="11.5" fontWeight="600" fontFamily="sans-serif">
              {backupHandle}
            </text>
            <text x="10" y="55" fill="#9E9D96" fontSize="9.5" fontFamily="monospace">
              Self-Healing Standby
            </text>
          </g>
        </svg>
      </div>
    </div>
  );
}
