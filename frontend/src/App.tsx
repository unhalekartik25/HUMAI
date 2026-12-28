import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Crosshair,
  Download,
  Eye,
  EyeOff,
  FileCheck2,
  KeyRound,
  Play,
  RefreshCw,
  RotateCcw,
  Server,
  Shield,
  ShieldCheck,
  Skull,
  StopCircle,
  WifiOff,
  XCircle,
} from "lucide-react";
import {
  api,
  ApiError,
  type AgentProfile,
  type AttackResult,
  type AttackType,
  type AuditLogEntry,
  type AuditVerifyResult,
  type CanaryProbeResult,
  type LiveHttpPinResult,
  type SourcePack,
  type TaskStateResponse,
} from "./api/client";
import { AcademyHome, TerracottaStarburst, type WorkspaceTabId } from "./components/AcademyHome";
import { QuickVerifyDrawer } from "./components/QuickVerifyDrawer";
import { SecurityFlowGraph } from "./components/SecurityFlowGraph";

const NAV_ITEMS: ReadonlyArray<{ id: WorkspaceTabId; label: string }> = [
  { id: "home", label: "Home" },
  { id: "network", label: "Agents" },
  { id: "task", label: "Teamwork" },
  { id: "attacks", label: "Attack Lab" },
  { id: "audit", label: "Control & Audit" },
];

const OWASP_SCORECARD = [
  { code: "ASI01", label: "Goal Hijack & Policy", attacks: ["bad-work", "policy-laundering"] as AttackType[] },
  {
    code: "ASI03",
    label: "Identity & Delegation",
    attacks: ["impersonation", "scope-escalation", "sleeper-cascading-poison"] as AttackType[],
  },
  { code: "ASI04", label: "Supply Chain Pinning", attacks: ["manifest-rug-pull"] as AttackType[] },
  { code: "ASI07", label: "Inter-Agent Auth", attacks: ["impersonation", "fake-reviews"] as AttackType[] },
  { code: "ASI08", label: "Cascading Failures", attacks: ["sleeper-cascading-poison"] as AttackType[] },
  { code: "ASI10", label: "Rogue & Sleeper Agents", attacks: ["bad-work", "sleeper-cascading-poison"] as AttackType[] },
] as const;

const TERMINAL_TASK_STATES = new Set([
  "COMMITTED",
  "ABORTED_BY_HUMAN",
  "FAILED",
  "POISON_PILL_ESCALATED",
]);
const PIPELINE_STEPS = ["QUEUED", "PLANNING", "DISCOVERING", "RESEARCHING", "AUDITING", "COMMITTED"];

const STATUS_BADGE: Record<AgentProfile["status"], string> = {
  ACTIVE: "bg-[#1E362D] border-[#335C4C] text-[#B8D0C6]",
  PROBATION: "bg-[#23333D] border-[#395566] text-[#C5D2DA]",
  PAUSED: "bg-[#3A301D] border-[#5E4E2D] text-[#E5B869]",
  REVOKED: "bg-[#2A1817] border-[#522B28] text-[#E3746B]",
  QUARANTINED: "bg-[#2A1817] border-[#522B28] text-[#E3746B]",
};

function isNetworkFailure(err: unknown): boolean {
  return err instanceof ApiError && err.status === 0;
}

function getInitials(operatorId: string): string {
  const parts = operatorId
    .split(/[-_\s]+/)
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return operatorId.slice(0, 2).toUpperCase() || "OP";
}

export function App() {
  const [activeTab, setActiveTab] = useState<WorkspaceTabId>("home");
  const [agents, setAgents] = useState<AgentProfile[]>([]);
  const [sourcePacks, setSourcePacks] = useState<SourcePack[]>([]);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [loadingInitial, setLoadingInitial] = useState(true);
  const [isOnline, setIsOnline] = useState<boolean>(navigator.onLine);
  const [healthOk, setHealthOk] = useState<boolean>(true);
  const [demoFallback, setDemoFallback] = useState<boolean>(true);

  const [operatorToken, setOperatorToken] = useState<string>(
    () => localStorage.getItem("vg_op_token") || "veriguild-local-operator-token",
  );
  const [operatorId, setOperatorId] = useState<string>(
    () => localStorage.getItem("vg_op_id") || "operator-alice",
  );
  const [showTokenModal, setShowTokenModal] = useState<boolean>(false);
  const [tokenInput, setTokenInput] = useState(operatorToken);
  const [operatorIdInput, setOperatorIdInput] = useState(operatorId);
  const [showTokenText, setShowTokenText] = useState(false);
  const [modalError, setModalError] = useState("");
  const [showResetConfirm, setShowResetConfirm] = useState(false);
  const [witnessPubKey, setWitnessPubKey] = useState("");
  const [expandedCards, setExpandedCards] = useState<Record<string, boolean>>({});
  const [canaryResults, setCanaryResults] = useState<Record<string, CanaryProbeResult>>({});
  const [probingAgentId, setProbingAgentId] = useState<string | null>(null);

  const [selectedPackId, setSelectedPackId] = useState("photosynthesis");
  const [autoFailover, setAutoFailover] = useState(true);
  const [simulateRogue, setSimulateRogue] = useState(false);
  const [simulatePoisonPill, setSimulatePoisonPill] = useState(false);
  const [simulatePolicyLaundering, setSimulatePolicyLaundering] = useState(false);
  const [activeTaskId, setActiveTaskId] = useState<string | null>(null);
  const [taskState, setTaskState] = useState<TaskStateResponse | null>(null);
  const [showReceipts, setShowReceipts] = useState(false);
  const [revealQuizAnswers, setRevealQuizAnswers] = useState(false);
  const pollRef = useRef<number | null>(null);
  const pollInFlightRef = useRef(false);
  const flightRecorderRef = useRef<HTMLDivElement | null>(null);

  const [defensesEnabled, setDefensesEnabled] = useState(true);
  const [runningAttack, setRunningAttack] = useState<string | null>(null);
  const [runAllProgress, setRunAllProgress] = useState<{ current: number; total: number } | null>(null);
  const [attackResults, setAttackResults] = useState<Record<string, AttackResult>>({});
  const [expandedSubResults, setExpandedSubResults] = useState<Record<string, boolean>>({});

  const [auditFilter, setAuditFilter] = useState("");
  const auditFilterRef = useRef(auditFilter);
  auditFilterRef.current = auditFilter;
  const didMountAuditRef = useRef(false);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResult | null>(null);

  const [isResetting, setIsResetting] = useState(false);
  const [isStartingTask, setIsStartingTask] = useState(false);
  const [isAbortingTask, setIsAbortingTask] = useState(false);
  const [isKillingWorker, setIsKillingWorker] = useState(false);
  const [controllingAgentId, setControllingAgentId] = useState<string | null>(null);
  const [isVerifyingAudit, setIsVerifyingAudit] = useState(false);
  const [externalBusy, setExternalBusy] = useState<"register" | "verify" | null>(null);
  const [externalPinResult, setExternalPinResult] = useState<LiveHttpPinResult | null>(null);
  const [externalNote, setExternalNote] = useState<string>("");
  const [bannerError, setBannerError] = useState<string>("");
  const [statusMessage, setStatusMessage] = useState<string>("");

  const tokenTriggerRef = useRef<HTMLButtonElement | null>(null);
  const tokenModalRef = useRef<HTMLFormElement | null>(null);
  const tokenInputRef = useRef<HTMLInputElement | null>(null);
  const resetModalRef = useRef<HTMLDivElement | null>(null);
  const resetCancelRef = useRef<HTMLButtonElement | null>(null);

  const openTokenModal = useCallback(
    (authMessage = "") => {
      setTokenInput(operatorToken);
      setOperatorIdInput(operatorId);
      setShowTokenText(false);
      setModalError(authMessage);
      setShowTokenModal(true);
    },
    [operatorToken, operatorId],
  );

  const closeTokenModal = useCallback(() => {
    setShowTokenModal(false);
    setModalError("");
    window.setTimeout(() => tokenTriggerRef.current?.focus(), 0);
  }, []);

  const closeResetModal = useCallback(() => {
    if (isResetting) return;
    setShowResetConfirm(false);
  }, [isResetting]);

  useEffect(() => {
    if (!showTokenModal) return;
    tokenInputRef.current?.focus();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closeTokenModal();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showTokenModal, closeTokenModal]);

  useEffect(() => {
    if (!showResetConfirm) return;
    resetCancelRef.current?.focus();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closeResetModal();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showResetConfirm, closeResetModal]);

  const refreshAll = useCallback(async () => {
    try {
      const [agentsRes, packsRes, logsRes, witnessRes] = await Promise.all([
        api.listAgents(),
        api.listSourcePacks(),
        api.listAuditLogs(80, auditFilterRef.current),
        api.getWitnessPublicKey(),
      ]);
      setHealthOk(true);
      setAgents(agentsRes.agents);
      setSourcePacks(packsRes.source_packs);
      setLogs(logsRes.logs);
      setWitnessPubKey(witnessRes.witness_public_key_hex);
      if (packsRes.source_packs.length > 0) {
        setSelectedPackId((prev) =>
          packsRes.source_packs.some((p) => p.id === prev) ? prev : packsRes.source_packs[0].id,
        );
      }
    } catch (err) {
      if (isNetworkFailure(err)) setHealthOk(false);
      setBannerError(err instanceof Error ? err.message : "Failed to load VeriGuild state");
    } finally {
      setLoadingInitial(false);
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    const onOnline = () => {
      setIsOnline(true);
      refreshAll();
    };
    const onOffline = () => setIsOnline(false);
    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);
    return () => {
      window.removeEventListener("online", onOnline);
      window.removeEventListener("offline", onOffline);
    };
  }, [refreshAll]);

  useEffect(() => {
    if (!didMountAuditRef.current) {
      didMountAuditRef.current = true;
      return;
    }
    const timer = window.setTimeout(async () => {
      try {
        const res = await api.listAuditLogs(80, auditFilter);
        setHealthOk(true);
        setLogs(res.logs);
      } catch (err) {
        if (isNetworkFailure(err)) setHealthOk(false);
      }
    }, 250);
    return () => window.clearTimeout(timer);
  }, [auditFilter]);

  const handleApiError = useCallback(
    (err: unknown) => {
      if (err instanceof ApiError && err.status === 401) {
        setBannerError("Valid X-Operator-Token required for human control actions.");
        openTokenModal("Invalid or missing X-Operator-Token. Enter a valid token and save.");
        return;
      }
      if (isNetworkFailure(err)) setHealthOk(false);
      setBannerError(err instanceof Error ? err.message : "Unexpected API error");
    },
    [openTokenModal],
  );

  useEffect(() => {
    if (!activeTaskId) return;
    let cancelled = false;
    const poll = async () => {
      if (pollInFlightRef.current) return;
      pollInFlightRef.current = true;
      try {
        const res = await api.getTask(activeTaskId);
        if (cancelled) return;
        setHealthOk(true);
        setTaskState(res);
        if (TERMINAL_TASK_STATES.has(res.task.status)) {
          if (pollRef.current) window.clearInterval(pollRef.current);
          pollRef.current = null;
          setActiveTaskId(null);
          setIsAbortingTask(false);
          await refreshAll();
        }
      } catch (err) {
        if (cancelled) return;
        if (pollRef.current) window.clearInterval(pollRef.current);
        pollRef.current = null;
        setActiveTaskId(null);
        setIsAbortingTask(false);
        handleApiError(err);
      } finally {
        pollInFlightRef.current = false;
      }
    };
    poll();
    pollRef.current = window.setInterval(poll, 350);
    return () => {
      cancelled = true;
      if (pollRef.current) window.clearInterval(pollRef.current);
      pollRef.current = null;
      pollInFlightRef.current = false;
    };
  }, [activeTaskId, refreshAll, handleApiError]);

  const handleSaveToken = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = tokenInput.trim();
    const trimmedOpId = operatorIdInput.trim() || "operator-local";
    if (!trimmed) {
      setModalError("Operator token cannot be empty.");
      tokenInputRef.current?.focus();
      return;
    }
    localStorage.setItem("vg_op_token", trimmed);
    localStorage.setItem("vg_op_id", trimmedOpId);
    setOperatorToken(trimmed);
    setOperatorId(trimmedOpId);
    setBannerError("");
    setStatusMessage(`Operator credentials saved (${trimmedOpId}).`);
    closeTokenModal();
  };

  const handleConfirmResetDemo = async () => {
    if (isResetting) return;
    setBannerError("");
    setStatusMessage("");
    setIsResetting(true);
    try {
      await api.resetDemo(operatorToken, operatorId);
      setTaskState(null);
      setActiveTaskId(null);
      setAttackResults({});
      setExpandedSubResults({});
      setCanaryResults({});
      setExternalPinResult(null);
      setExternalNote("");
      setVerifyResult(null);
      setRevealQuizAnswers(false);
      setShowResetConfirm(false);
      await refreshAll();
      setStatusMessage("Demo environment reset to clean seeded state.");
    } catch (err) {
      setShowResetConfirm(false);
      handleApiError(err);
    } finally {
      setIsResetting(false);
    }
  };

  const handleStartTask = async () => {
    if (isStartingTask || isTaskRunning) return;
    setBannerError("");
    setStatusMessage("");
    setIsStartingTask(true);
    try {
      const started = await api.startTask(operatorToken, operatorId, {
        source_pack_id: selectedPackId,
        auto_failover: autoFailover,
        simulate_rogue_worker: simulateRogue,
        simulate_poison_pill: simulatePoisonPill,
        simulate_policy_laundering: simulatePolicyLaundering,
        use_demo_fallback: demoFallback,
        step_delay_ms: 1200,
      });
      setRevealQuizAnswers(false);
      setActiveTaskId(started.task_id);
    } catch (err) {
      handleApiError(err);
    } finally {
      setIsStartingTask(false);
    }
  };

  const handleAbortTask = async () => {
    if (!taskState || isAbortingTask) return;
    setBannerError("");
    setIsAbortingTask(true);
    try {
      await api.abortTask(operatorToken, operatorId, taskState.task.id);
      setTaskState((prev) =>
        prev ? { ...prev, task: { ...prev.task, cancel_requested: true } } : prev,
      );
    } catch (err) {
      setIsAbortingTask(false);
      handleApiError(err);
    }
  };

  const handleKillCurrentWorker = async () => {
    const workerId = taskState?.task.current_worker_id;
    if (!workerId || isKillingWorker) return;
    setBannerError("");
    setIsKillingWorker(true);
    try {
      await api.controlAgent(
        operatorToken,
        operatorId,
        workerId,
        "REVOKED",
        "Mid-task operator kill switch",
      );
      await refreshAll();
      setStatusMessage(`Revoked active worker (${activeWorkerHandle}).`);
    } catch (err) {
      handleApiError(err);
    } finally {
      setIsKillingWorker(false);
    }
  };

  const executeAttack = async (
    type: AttackType,
    modeDefenses: boolean,
  ): Promise<"ok" | "auth_error" | "error"> => {
    setBannerError("");
    setRunningAttack(type);
    try {
      const res = await api.runAttack(operatorToken, operatorId, type, modeDefenses);
      const resultKey = `${type}:${modeDefenses ? "on" : "off"}`;
      setAttackResults((prev) => ({ ...prev, [resultKey]: res }));
      await refreshAll();
      return "ok";
    } catch (err) {
      handleApiError(err);
      if (err instanceof ApiError && err.status === 401) return "auth_error";
      return "error";
    } finally {
      setRunningAttack(null);
    }
  };

  const handleRunAttack = async (type: AttackType) => {
    if (runningAttack !== null || runAllProgress !== null) return;
    await executeAttack(type, defensesEnabled);
  };

  const handleRunAllAttacks = async () => {
    if (runningAttack !== null || runAllProgress !== null) return;
    const list: AttackType[] = [
      "impersonation",
      "fake-reviews",
      "bad-work",
      "scope-escalation",
      "manifest-rug-pull",
      "sleeper-cascading-poison",
      "policy-laundering",
    ];
    const modeSnapshot = defensesEnabled;
    for (let i = 0; i < list.length; i++) {
      setRunAllProgress({ current: i + 1, total: list.length });
      const outcome = await executeAttack(list[i], modeSnapshot);
      if (outcome === "auth_error") break;
    }
    setRunAllProgress(null);
  };

  const handleControlAgent = async (
    agentId: string,
    nextStatus: "ACTIVE" | "PAUSED" | "REVOKED",
  ) => {
    if (controllingAgentId !== null) return;
    setBannerError("");
    setStatusMessage("");
    setControllingAgentId(agentId);
    try {
      const res = await api.controlAgent(
        operatorToken,
        operatorId,
        agentId,
        nextStatus,
        nextStatus === "REVOKED" ? "Operator triggered Kill Switch" : `Operator set ${nextStatus}`,
      );
      await refreshAll();
      setStatusMessage(`Agent ${res.agent.handle} set to ${nextStatus}.`);
    } catch (err) {
      handleApiError(err);
    } finally {
      setControllingAgentId(null);
    }
  };

  const handleRunCanary = async (agentId: string) => {
    if (probingAgentId !== null) return;
    setBannerError("");
    setStatusMessage("");
    setProbingAgentId(agentId);
    try {
      const res = await api.runCanaryProbe(operatorToken, operatorId, agentId);
      setCanaryResults((prev) => ({ ...prev, [agentId]: res }));
      await refreshAll();
      setStatusMessage(
        res.passed
          ? `Stealth Canary PASSED for ${res.handle}.`
          : `Stealth Canary CAUGHT sleeper ${res.handle} -> QUARANTINED!`,
      );
    } catch (err) {
      handleApiError(err);
    } finally {
      setProbingAgentId(null);
    }
  };

  const handleRepinManifest = async (agentId: string) => {
    if (controllingAgentId !== null) return;
    setBannerError("");
    setControllingAgentId(agentId);
    try {
      const res = await api.repinManifest(operatorToken, operatorId, agentId);
      await refreshAll();
      setStatusMessage(`Re-pinned A2A manifest for ${res.agent.handle}.`);
    } catch (err) {
      handleApiError(err);
    } finally {
      setControllingAgentId(null);
    }
  };

  const handleVerifyAuditChain = async () => {
    if (isVerifyingAudit) return;
    setBannerError("");
    setIsVerifyingAudit(true);
    try {
      const res = await api.verifyAuditChain();
      setHealthOk(true);
      setVerifyResult(res);
    } catch (err) {
      handleApiError(err);
    } finally {
      setIsVerifyingAudit(false);
    }
  };

  const handleRegisterExternal = async () => {
    if (externalBusy !== null) return;
    setBannerError("");
    setExternalNote("");
    setExternalBusy("register");
    try {
      const res = await api.registerExternalAgent(operatorToken, operatorId, "http://127.0.0.1:8001");
      setExternalPinResult(null);
      await refreshAll();
      setExternalNote(
        `Registered & SHA-256 pinned ${res.agent.handle} (sig=${res.cross_process_signature_valid ? "VERIFIED" : "INVALID"}, pin=${res.pinned_hash.slice(0, 12)}...).`,
      );
    } catch (err) {
      if (err instanceof ApiError && err.status === 503) {
        setExternalNote(err.message);
      } else {
        handleApiError(err);
      }
    } finally {
      setExternalBusy(null);
    }
  };

  const handleVerifyLiveHttpPin = async (agentId: string) => {
    if (externalBusy !== null) return;
    setBannerError("");
    setExternalNote("");
    setExternalBusy("verify");
    try {
      const res = await api.verifyLiveHttpPin(operatorToken, operatorId, agentId);
      setExternalPinResult(res);
      await refreshAll();
      setExternalNote(
        res.status === "PIN_VALID"
          ? `Live HTTP Pin VALID (${res.live_hash.slice(0, 12)}... matches pin).`
          : `RUG_PULL_DETECTED on ${res.agent.handle}! Changed fields: ${res.changed_fields.join(", ")}.`,
      );
    } catch (err) {
      if (err instanceof ApiError && err.status === 503) {
        setExternalNote(err.message);
      } else {
        handleApiError(err);
      }
    } finally {
      setExternalBusy(null);
    }
  };

  const navigateFromHome = (
    tab: WorkspaceTabId,
    opts?: { focusBundle?: boolean; packId?: string },
  ) => {
    if (opts?.packId) setSelectedPackId(opts.packId);
    setActiveTab(tab);
    if (opts?.focusBundle) {
      window.setTimeout(() => {
        flightRecorderRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
      }, 120);
    }
  };

  const mutationsDisabled = !isOnline || !healthOk;
  const isTaskRunning = Boolean(activeTaskId) && !TERMINAL_TASK_STATES.has(taskState?.task.status || "");
  const activeWorkerHandle = taskState?.task.current_worker_id
    ? agents.find((a) => a.id === taskState.task.current_worker_id)?.handle ||
      taskState.task.current_worker_id
    : null;
  const selectedPack = sourcePacks.find((p) => p.id === selectedPackId) || sourcePacks[0] || null;
  const activeAgentsCount = agents.filter((a) => a.status === "ACTIVE").length;
  const anchorAgentsCount = agents.filter((a) => a.is_trust_anchor).length;
  const avgReputation =
    agents.length > 0 ? agents.reduce((acc, a) => acc + a.reputation_score, 0) / agents.length : 0;
  const externalAgent = agents.find((a) => Boolean(a.external_url)) || null;

  const getOwaspState = (
    code: (typeof OWASP_SCORECARD)[number]["code"],
  ): "EXPOSED" | "TESTED" | "PROTECTED" => {
    if (!defensesEnabled) return "EXPOSED";
    const card = OWASP_SCORECARD.find((item) => item.code === code);
    const attackTested = card?.attacks.some((atk) => attackResults[`${atk}:on`]?.blocked) ?? false;
    if (code === "ASI04" && (attackTested || externalPinResult?.status === "RUG_PULL_DETECTED")) {
      return "TESTED";
    }
    if (code === "ASI08" && (attackTested || taskState?.task.status === "POISON_PILL_ESCALATED")) {
      return "TESTED";
    }
    if (code === "ASI10" && (attackTested || Object.values(canaryResults).some((c) => !c.passed))) {
      return "TESTED";
    }
    return attackTested ? "TESTED" : "PROTECTED";
  };

  const defendedScore = defensesEnabled ? 7 : 0;

  return (
    <div className="min-h-screen bg-[#0E0E0D] text-[#F5F4EF] flex flex-col">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:px-3 focus:py-2 focus:rounded-full focus:bg-[#FAF9F5] focus:text-[#141413] focus:text-xs focus:font-semibold"
      >
        Skip to main content
      </a>

      {/* Minimalist Top Navigation Bar */}
      <header className="sticky top-0 z-30 h-16 bg-[#0E0E0D]/95 backdrop-blur border-b border-[#1E1E1C]">
        <div className="max-w-6xl mx-auto h-full px-4 flex items-center justify-between gap-4">
          <div className="flex items-center gap-6 min-w-0">
            <button
              type="button"
              onClick={() => setActiveTab("home")}
              className="flex items-center gap-2.5 shrink-0 focus:outline-none"
            >
              <TerracottaStarburst className="w-5 h-5" />
              <span className="font-serif text-xl text-[#F5F4EF] tracking-tight">VeriGuild</span>
            </button>

            <nav aria-label="Primary workspaces" className="hidden md:flex items-center gap-1">
              {NAV_ITEMS.map(({ id, label }) => {
                const selected = activeTab === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setActiveTab(id)}
                    className={`px-3 py-1.5 rounded-full text-sm transition ${
                      selected
                        ? "text-[#F5F4EF] bg-[#1C1C1A] font-medium"
                        : "text-[#A8A7A0] hover:text-[#F5F4EF]"
                    }`}
                  >
                    {label}
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="flex items-center gap-2.5">
            {isTaskRunning && activeTab !== "task" && (
              <button
                type="button"
                onClick={() => setActiveTab("task")}
                className="hidden sm:inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-full bg-[#1C1C1A] border border-[#D97757]/50 text-[#E8B09A]"
              >
                <Activity className="w-3.5 h-3.5 animate-pulse" aria-hidden="true" />
                {taskState?.task.status}
              </button>
            )}

            <button
              type="button"
              onClick={() => setActiveTab("attacks")}
              className="inline-flex items-center gap-2 rounded-full bg-[#1C1C1A] border border-[#2A2A27] hover:border-[#3E3E3A] px-3 py-1.5 text-xs text-[#EAE8E1] transition"
            >
              <span
                className={`w-2 h-2 rounded-full ${
                  defensesEnabled ? "bg-[#7EB396]" : "bg-[#E3746B]"
                }`}
                aria-hidden="true"
              />
              <span>{defensesEnabled ? "Defenses ON" : "Defenses OFF"}</span>
            </button>

            <button
              ref={tokenTriggerRef}
              type="button"
              title={`Operator: ${operatorId} (click to edit credentials or reset demo)`}
              onClick={() => openTokenModal()}
              className="w-8 h-8 rounded-full bg-[#D94436] hover:bg-[#C73A2D] text-[#FAF9F5] text-xs font-semibold flex items-center justify-center transition shadow-sm"
            >
              {getInitials(operatorId)}
            </button>
          </div>
        </div>

        {/* Mobile Nav Strip */}
        <div className="md:hidden flex items-center gap-1 overflow-x-auto px-4 pb-2 bg-[#0E0E0D] border-b border-[#1E1E1C]">
          {NAV_ITEMS.map(({ id, label }) => {
            const selected = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setActiveTab(id)}
                className={`px-3 py-1 rounded-full text-xs whitespace-nowrap ${
                  selected ? "bg-[#1C1C1A] text-[#F5F4EF] font-medium" : "text-[#9E9D96]"
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>
      </header>

      <main id="main-content" className="flex-1 max-w-6xl w-full mx-auto px-4 py-6 pb-24 space-y-5">
        {(!isOnline || !healthOk) && (
          <div
            role="alert"
            className="rounded-2xl bg-[#2A1817] border border-[#522B28] px-4 py-3 text-xs text-[#E3746B] flex flex-wrap items-center justify-between gap-2"
          >
            <div className="flex items-center gap-2">
              <WifiOff className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>
                {!isOnline
                  ? "Browser network connection is offline."
                  : "Cannot reach VeriGuild API server. Ensure uvicorn is running on port 8000."}
              </span>
            </div>
            <button
              type="button"
              onClick={refreshAll}
              className="rounded-full bg-[#343431] hover:bg-[#42423E] text-[#EAE8E1] px-3 py-1 font-medium"
            >
              Retry
            </button>
          </div>
        )}

        {bannerError && (
          <div
            role="alert"
            className="rounded-2xl bg-[#2A1817] border border-[#522B28] px-4 py-3 text-xs text-[#E3746B] flex items-center justify-between gap-2"
          >
            <span>{bannerError}</span>
            <button
              type="button"
              onClick={() => setBannerError("")}
              className="underline hover:text-[#F5F4EF]"
            >
              Dismiss
            </button>
          </div>
        )}

        {statusMessage && (
          <div
            role="status"
            aria-live="polite"
            className="rounded-2xl bg-[#1E362D]/60 border border-[#335C4C] px-4 py-2.5 text-xs text-[#B8D0C6] flex items-center justify-between gap-2"
          >
            <span>{statusMessage}</span>
            <button
              type="button"
              onClick={() => setStatusMessage("")}
              className="underline hover:text-[#F5F4EF]"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* HOME VIEW (Claude Academy Hero + Featured Strip + Fanned 5-Card Deck) */}
        {activeTab === "home" && (
          <AcademyHome defendedScore={defendedScore} onNavigate={navigateFromHome} />
        )}

        {/* TAB 1: AGENT PROFILES */}
        {activeTab === "network" && (
          <section className="space-y-5">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="space-y-1">
                <h1 className="text-3xl font-serif text-[#F5F4EF] tracking-tight">
                  Agent Profiles &amp; Supply Chain Pins
                </h1>
                <p className="text-sm text-[#9E9D96]">
                  Cryptographic Ed25519 identities, A2A v1.0 Agent Cards, Stealth Canaries, and live cross-process peers.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setActiveTab("task")}
                  className="rounded-full bg-[#FAF9F5] hover:bg-[#EAE8E0] text-[#141413] text-xs font-medium px-4 py-2 transition"
                >
                  Open 3-Agent Pipeline
                </button>
                <button
                  type="button"
                  onClick={refreshAll}
                  className="inline-flex items-center gap-1.5 rounded-full bg-[#2B2B28] hover:bg-[#3A3A37] text-[#EAE8E1] text-xs px-3.5 py-2 transition"
                >
                  <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" /> Refresh
                </button>
              </div>
            </div>

            {/* Fleet Stats Strip */}
            <div className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] px-5 py-3.5 flex flex-wrap items-center justify-between gap-4 text-xs">
              <div className="flex flex-wrap items-center gap-6">
                <div>
                  <span className="text-[#9E9D96]">Active Fleet </span>
                  <span className="font-mono font-semibold text-[#F5F4EF]">
                    {activeAgentsCount}/{agents.length}
                  </span>
                </div>
                <div>
                  <span className="text-[#9E9D96]">Trust Anchors </span>
                  <span className="font-mono font-semibold text-[#C5D2DA]">{anchorAgentsCount}</span>
                </div>
                <div>
                  <span className="text-[#9E9D96]">Mean Reputation </span>
                  <span className="font-mono font-semibold text-[#B8D0C6]">
                    {avgReputation.toFixed(1)}
                  </span>
                </div>
              </div>
              <label className="flex items-center gap-2 text-xs text-[#9E9D96] cursor-pointer">
                <input
                  type="checkbox"
                  checked={demoFallback}
                  onChange={(e) => setDemoFallback(e.target.checked)}
                  className="accent-[#D97757]"
                />
                Deterministic Offline AI Mode
              </label>
            </div>

            {/* Live External Cross-Process A2A Agent (Port 8001) Card */}
            <div className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Server className="w-4 h-4 text-[#D97757]" aria-hidden="true" />
                    <h2 className="font-serif text-lg text-[#F5F4EF]">
                      Live External A2A v1.0 Agent (Port 8001)
                    </h2>
                    <span className="font-mono text-[11px] px-2 py-0.5 rounded-full bg-[#23333D] text-[#C5D2DA]">
                      ASI04 Cross-Process
                    </span>
                  </div>
                  <p className="text-xs font-mono text-[#9E9D96]">
                    Boot:{" "}
                    <span className="text-[#EAE8E1]">
                      uvicorn external_agent_server:app --port 8001
                    </span>{" "}
                    · Rug Pull:{" "}
                    <span className="text-[#E3746B]">
                      curl -X POST http://127.0.0.1:8001/simulate-rug-pull
                    </span>
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={mutationsDisabled || externalBusy !== null}
                    onClick={handleRegisterExternal}
                    className="rounded-full bg-[#FAF9F5] hover:bg-[#EAE8E0] text-[#141413] text-xs font-medium px-4 py-2 disabled:opacity-40 transition"
                  >
                    {externalBusy === "register"
                      ? "Connecting..."
                      : "Register & Pin 127.0.0.1:8001"}
                  </button>
                  <button
                    type="button"
                    disabled={mutationsDisabled || externalBusy !== null || !externalAgent}
                    onClick={() => externalAgent && handleVerifyLiveHttpPin(externalAgent.id)}
                    className="rounded-full bg-[#343431] hover:bg-[#42423E] text-[#EAE8E1] text-xs font-medium px-4 py-2 disabled:opacity-40 transition"
                  >
                    {externalBusy === "verify" ? "Fetching..." : "Verify Live HTTP Manifest Pin"}
                  </button>
                </div>
              </div>

              {externalNote && (
                <div
                  role="status"
                  className={`text-xs font-mono px-3.5 py-2.5 rounded-xl border ${
                    externalPinResult?.status === "RUG_PULL_DETECTED"
                      ? "bg-[#2A1817] border-[#522B28] text-[#E3746B]"
                      : externalNote.includes("offline")
                        ? "bg-[#3A301D]/60 border-[#5E4E2D] text-[#E5B869]"
                        : "bg-[#1E362D]/60 border-[#335C4C] text-[#B8D0C6]"
                  }`}
                >
                  {externalNote}
                </div>
              )}

              {externalPinResult && (
                <div className="rounded-xl bg-[#141413] border border-[#2A2A27] p-3.5 text-xs space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                    <span
                      className={
                        externalPinResult.status === "PIN_VALID"
                          ? "text-[#7EB396] font-semibold"
                          : "text-[#E3746B] font-semibold"
                      }
                    >
                      {externalPinResult.status}
                    </span>
                    <span className="text-[#9E9D96]">
                      Cross-Process Ed25519 Sig:{" "}
                      <strong className="text-[#F5F4EF]">
                        {externalPinResult.cross_process_signature_valid ? "VALID ✓" : "FAILED"}
                      </strong>
                    </span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono text-[11px] text-[#9E9D96]">
                    <div>Pinned SHA-256: {externalPinResult.pinned_hash.slice(0, 24)}...</div>
                    <div>Live HTTP SHA-256: {externalPinResult.live_hash.slice(0, 24)}...</div>
                  </div>
                  {externalPinResult.changed_fields.length > 0 && (
                    <pre className="max-h-32 overflow-auto text-[11px] font-mono text-[#E3746B] bg-[#1C1C1A] p-2.5 rounded-lg border border-[#522B28]">
                      {JSON.stringify(externalPinResult.diff, null, 2)}
                    </pre>
                  )}
                </div>
              )}
            </div>

            {loadingInitial ? (
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {[1, 2, 3].map((n) => (
                  <div
                    key={n}
                    className="h-52 rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] animate-pulse"
                  />
                ))}
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {agents.map((agent) => {
                  const leasePct = Math.min(
                    100,
                    Math.round((agent.tasks_used_this_hour / agent.max_tasks_per_hour) * 100),
                  );
                  const isBusy = controllingAgentId === agent.id;
                  return (
                    <div
                      key={agent.id}
                      className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-4 flex flex-col justify-between gap-3"
                    >
                      <div className="space-y-2.5">
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-serif text-base text-[#F5F4EF] truncate">
                                {agent.handle}
                              </span>
                              {agent.is_trust_anchor && (
                                <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-[#23333D] text-[#C5D2DA]">
                                  ANCHOR
                                </span>
                              )}
                              {agent.external_url && (
                                <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-[#3E281F] text-[#E8B09A]">
                                  HTTP:8001
                                </span>
                              )}
                            </div>
                            <div className="text-xs text-[#9E9D96] mt-0.5">
                              Owner: <span className="text-[#EAE8E1]">{agent.owner_id}</span>
                            </div>
                          </div>
                          <span
                            className={`text-[11px] font-mono px-2.5 py-0.5 rounded-full border shrink-0 ${STATUS_BADGE[agent.status]}`}
                          >
                            {agent.status}
                          </span>
                        </div>

                        <div className="grid grid-cols-2 gap-2 rounded-xl bg-[#141413] border border-[#2A2A27] p-2.5 text-xs">
                          <div>
                            <div className="text-[#73726C]">Reputation</div>
                            <div className="font-mono font-semibold text-[#F5F4EF]">
                              {agent.reputation_score.toFixed(1)}
                            </div>
                          </div>
                          <div>
                            <div className="text-[#73726C]">Confidence</div>
                            <div className="font-mono font-semibold text-[#B8D0C6]">
                              {(agent.confidence_trust * 100).toFixed(0)}% ({agent.trust_trials})
                            </div>
                          </div>
                        </div>

                        <div className="text-xs space-y-1">
                          <div className="flex justify-between text-[#9E9D96]">
                            <span>Capability Lease</span>
                            <span className="font-mono text-[#EAE8E1]">
                              {agent.tasks_used_this_hour}/{agent.max_tasks_per_hour} hr
                            </span>
                          </div>
                          <div className="h-1.5 rounded-full bg-[#141413] overflow-hidden border border-[#2A2A27]">
                            <div
                              className="h-full bg-[#D97757] transition-all"
                              style={{ width: `${leasePct}%` }}
                            />
                          </div>
                        </div>

                        <div className="flex flex-wrap gap-1.5">
                          {agent.capabilities.map((cap) => (
                            <span
                              key={cap}
                              className="text-[11px] px-2 py-0.5 rounded-full bg-[#141413] border border-[#2A2A27] text-[#9E9D96]"
                            >
                              {cap}
                            </span>
                          ))}
                        </div>

                        <div className="rounded-xl bg-[#141413] border border-[#2A2A27] p-2.5 space-y-1.5">
                          <div className="flex items-center justify-between text-xs font-mono">
                            <span
                              className={
                                agent.manifest_pin_valid ? "text-[#7EB396]" : "text-[#E3746B]"
                              }
                            >
                              {agent.manifest_pin_valid ? "PINNED ✓" : "DRIFT DETECTED ⚠"}
                            </span>
                            <span className="text-[#73726C]">
                              {agent.pinned_manifest_hash
                                ? `${agent.pinned_manifest_hash.slice(0, 10)}...`
                                : "unpinned"}
                            </span>
                          </div>
                          <button
                            type="button"
                            aria-expanded={Boolean(expandedCards[agent.id])}
                            onClick={() =>
                              setExpandedCards((prev) => ({ ...prev, [agent.id]: !prev[agent.id] }))
                            }
                            className="text-xs text-[#C5D2DA] hover:underline"
                          >
                            {expandedCards[agent.id] ? "Hide A2A v1.0 Card" : "Inspect A2A v1.0 Card"}
                          </button>
                          {expandedCards[agent.id] && (
                            <pre className="max-h-36 overflow-auto text-[11px] font-mono text-[#EAE8E1] bg-[#1C1C1A] p-2 rounded-lg border border-[#2A2A27]">
                              {JSON.stringify(agent.agent_card, null, 2)}
                            </pre>
                          )}
                          {canaryResults[agent.id] && (
                            <div
                              className={`text-xs ${
                                canaryResults[agent.id].passed ? "text-[#7EB396]" : "text-[#E3746B]"
                              }`}
                            >
                              Canary: {canaryResults[agent.id].passed ? "PASSED" : "SLEEPER CAUGHT"} —{" "}
                              {canaryResults[agent.id].verdict}
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="pt-2.5 border-t border-[#2A2A27] flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap gap-1.5">
                          <button
                            type="button"
                            disabled={mutationsDisabled || probingAgentId !== null}
                            onClick={() => handleRunCanary(agent.id)}
                            className="inline-flex items-center gap-1 text-xs px-3 py-1 rounded-full bg-[#2B2B28] hover:bg-[#383834] text-[#EAE8E1] disabled:opacity-40"
                          >
                            <Crosshair className="w-3 h-3 text-[#D97757]" aria-hidden="true" />
                            {probingAgentId === agent.id ? "Probing..." : "Canary"}
                          </button>
                          {!agent.manifest_pin_valid && (
                            <button
                              type="button"
                              disabled={mutationsDisabled || isBusy}
                              onClick={() => handleRepinManifest(agent.id)}
                              className="text-xs px-3 py-1 rounded-full bg-[#FAF9F5] hover:bg-[#EAE8E0] text-[#141413] font-medium disabled:opacity-40"
                            >
                              Re-Pin
                            </button>
                          )}
                        </div>
                        <div className="flex gap-1.5">
                          {agent.status !== "ACTIVE" ? (
                            <button
                              type="button"
                              disabled={mutationsDisabled || isBusy}
                              onClick={() => handleControlAgent(agent.id, "ACTIVE")}
                              className="text-xs px-3 py-1 rounded-full bg-[#1E362D] hover:bg-[#27463A] text-[#B8D0C6] disabled:opacity-40"
                            >
                              {isBusy ? "Updating..." : "Restore"}
                            </button>
                          ) : (
                            <>
                              <button
                                type="button"
                                disabled={mutationsDisabled || isBusy}
                                onClick={() => handleControlAgent(agent.id, "PAUSED")}
                                className="text-xs px-3 py-1 rounded-full bg-[#3A301D] hover:bg-[#4B3F27] text-[#E5B869] disabled:opacity-40"
                              >
                                {isBusy ? "..." : "Pause"}
                              </button>
                              <button
                                type="button"
                                disabled={mutationsDisabled || isBusy}
                                onClick={() => handleControlAgent(agent.id, "REVOKED")}
                                className="text-xs px-3 py-1 rounded-full bg-[#2A1817] border border-[#522B28] hover:bg-[#3A2220] text-[#E3746B] disabled:opacity-40"
                              >
                                {isBusy ? "..." : "Revoke"}
                              </button>
                            </>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        )}

        {/* TAB 2: 3-AGENT TEAMWORK & FLIGHT RECORDER */}
        {activeTab === "task" && (
          <section className="space-y-5">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="space-y-1">
                <h1 className="text-3xl font-serif text-[#F5F4EF] tracking-tight">
                  Verifiable 3-Agent Pipeline
                </h1>
                <p className="text-sm text-[#9E9D96]">
                  Planner-Alpha seals Hop-0 Policy Envelopes, mints attenuated tickets, and coordinates Self-Healing Failover.
                </p>
              </div>
              {isTaskRunning && (
                <div className="flex flex-wrap items-center gap-2">
                  {taskState?.task.current_worker_id && (
                    <button
                      type="button"
                      disabled={
                        mutationsDisabled ||
                        isKillingWorker ||
                        Boolean(taskState.task.cancel_requested)
                      }
                      onClick={handleKillCurrentWorker}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full bg-[#3A301D] border border-[#5E4E2D] text-xs font-medium text-[#E5B869] disabled:opacity-50"
                    >
                      <Skull className="w-3.5 h-3.5" aria-hidden="true" />
                      {isKillingWorker ? "Killing..." : `Kill ${activeWorkerHandle || "Worker"}`}
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={
                      mutationsDisabled ||
                      isAbortingTask ||
                      Boolean(taskState?.task.cancel_requested)
                    }
                    onClick={handleAbortTask}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full bg-[#2A1817] border border-[#522B28] text-xs font-medium text-[#E3746B] disabled:opacity-50"
                  >
                    <StopCircle className="w-3.5 h-3.5" aria-hidden="true" />
                    {isAbortingTask || taskState?.task.cancel_requested ? "Aborting..." : "Abort Task"}
                  </button>
                </div>
              )}
            </div>

            {/* Controls Card */}
            <div className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-5 space-y-4">
              <div className="flex flex-wrap items-center gap-4">
                <div className="min-w-[240px]">
                  <label htmlFor="source-pack-select" className="sr-only">
                    Curriculum Source Pack
                  </label>
                  <select
                    id="source-pack-select"
                    value={selectedPackId}
                    onChange={(e) => setSelectedPackId(e.target.value)}
                    className="w-full rounded-xl bg-[#141413] border border-[#30302D] px-3.5 py-2 text-sm text-[#F5F4EF]"
                  >
                    {sourcePacks.length === 0 ? (
                      <option value="">No source packs loaded</option>
                    ) : (
                      sourcePacks.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.subject}: {p.title}
                        </option>
                      ))
                    )}
                  </select>
                </div>

                <label className="flex items-center gap-2 text-xs text-[#EAE8E1] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={autoFailover}
                    onChange={(e) => setAutoFailover(e.target.checked)}
                    className="accent-[#D97757]"
                  />
                  Auto Failover
                </label>

                <label className="flex items-center gap-2 text-xs text-[#E3746B] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={simulateRogue}
                    onChange={(e) => setSimulateRogue(e.target.checked)}
                    className="accent-[#E3746B]"
                  />
                  Inject Rogue Worker
                </label>

                <label className="flex items-center gap-2 text-xs text-[#E5B869] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={simulatePoisonPill}
                    onChange={(e) => setSimulatePoisonPill(e.target.checked)}
                    className="accent-[#E5B869]"
                  />
                  Simulate Poison-Pill
                </label>

                <label className="flex items-center gap-2 text-xs text-[#E8B09A] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={simulatePolicyLaundering}
                    onChange={(e) => setSimulatePolicyLaundering(e.target.checked)}
                    className="accent-[#D97757]"
                  />
                  Simulate Planner Constraint Laundering
                </label>

                <button
                  type="button"
                  disabled={isTaskRunning || isStartingTask || mutationsDisabled || !selectedPackId}
                  onClick={handleStartTask}
                  className="sm:ml-auto inline-flex items-center gap-2 px-5 py-2 rounded-full bg-[#FAF9F5] hover:bg-[#EAE8E0] text-sm font-medium text-[#141413] disabled:opacity-50 transition"
                >
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                  {isStartingTask
                    ? "Starting..."
                    : isTaskRunning
                      ? `Running (${taskState?.task.status})...`
                      : "Run 3-Agent Task"}
                </button>
              </div>

              {/* Sealed Root Policy Envelope Strip */}
              <div className="rounded-xl bg-[#141413] border border-[#2A2A27] px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-medium text-[#C5D2DA] mr-1">Sealed Root Policy Envelope:</span>
                  {["Strict Grounding ✓", "No External URLs ✓", "No PII ✓", "Grade-8 Level ✓"].map(
                    (badge) => (
                      <span
                        key={badge}
                        className="px-2 py-0.5 rounded-full bg-[#1E362D]/70 border border-[#335C4C] text-[#B8D0C6] font-mono text-[11px]"
                      >
                        {badge}
                      </span>
                    ),
                  )}
                </div>
                {taskState?.policy_envelope?.policy_envelope_hash && (
                  <span className="font-mono text-[#9E9D96]">
                    EnvHash: {taskState.policy_envelope.policy_envelope_hash.slice(0, 12)}...
                  </span>
                )}
              </div>

              <SecurityFlowGraph taskState={taskState} agents={agents} />

              {taskState && (
                <div className="space-y-2 pt-1">
                  <div className="grid grid-cols-3 sm:grid-cols-6 gap-2">
                    {PIPELINE_STEPS.map((step) => {
                      const current = taskState.task.status;
                      const active = current === step;
                      const idxCurrent = PIPELINE_STEPS.indexOf(current);
                      const idxStep = PIPELINE_STEPS.indexOf(step);
                      const completed =
                        current === "COMMITTED" || (idxCurrent > idxStep && idxCurrent !== -1);
                      return (
                        <div
                          key={step}
                          className={`text-[11px] font-mono text-center px-2 py-1.5 rounded-full border ${
                            active
                              ? "bg-[#3E281F] border-[#D97757] text-[#F5F4EF] font-semibold"
                              : completed
                                ? "bg-[#1E362D]/70 border-[#335C4C] text-[#B8D0C6]"
                                : "bg-[#141413] border-[#2A2A27] text-[#73726C]"
                          }`}
                        >
                          {step}
                        </div>
                      );
                    })}
                  </div>
                  {taskState.task.cancel_requested &&
                    !TERMINAL_TASK_STATES.has(taskState.task.status) && (
                      <div role="status" className="text-xs text-[#E5B869] font-medium">
                        Abort requested — halting before next state transition...
                      </div>
                    )}
                </div>
              )}
            </div>

            {!taskState && selectedPack && (
              <div className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-serif text-lg text-[#F5F4EF]">
                    Ground-Truth Pack: {selectedPack.title}
                  </h3>
                  <span className="text-xs text-[#9E9D96]">
                    Click Run 3-Agent Task above to watch live verification
                  </span>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                  {selectedPack.facts.map((fact) => (
                    <div
                      key={fact.fact_id}
                      className="rounded-xl bg-[#141413] border border-[#2A2A27] p-3 text-xs text-[#EAE8E1]"
                    >
                      <span className="font-mono font-semibold text-[#D97757] mr-1.5">
                        [{fact.fact_id}]
                      </span>
                      {fact.statement}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {taskState?.task.status === "ABORTED_BY_HUMAN" && (
              <div
                role="alert"
                className="rounded-2xl bg-[#2A1817] border border-[#522B28] p-4 text-sm text-[#E3746B]"
              >
                <strong>Task Aborted Mid-Flight by Human Operator:</strong> Execution halted before
                commit and uncommitted rewards were rolled back.
              </div>
            )}

            {taskState?.task.status === "FAILED" && (
              <div
                role="alert"
                className="rounded-2xl bg-[#2A1817] border border-[#522B28] p-4 text-sm text-[#E3746B]"
              >
                <strong>Task Halted ({taskState.task.quality_verdict || "FAILED"}):</strong>{" "}
                Inspect the Black-Box Liability Verdict and Forensic Bundle below.
              </div>
            )}

            {taskState?.task.status === "POISON_PILL_ESCALATED" && (
              <div
                role="alert"
                className="rounded-2xl bg-[#3A301D]/60 border border-[#5E4E2D] p-4 text-xs text-[#E5B869] space-y-1"
              >
                <div className="font-serif text-base">
                  POISON_PILL_CIRCUIT_BREAKER Tripped (OWASP ASI08)
                </div>
                <p>
                  2 consecutive worker failures occurred on this task. Failover stopped automatically
                  after max_failovers=1 so the healthy backup worker stayed ACTIVE.
                </p>
              </div>
            )}

            {/* Black-Box Liability Verdict + Forensic Evidence Bundle */}
            <div ref={flightRecorderRef}>
              {taskState && TERMINAL_TASK_STATES.has(taskState.task.status) && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  {taskState.liability_verdict && (
                    <div
                      className={`rounded-2xl border p-4 space-y-1.5 text-xs ${
                        taskState.liability_verdict.status === "CLEAN_EXECUTION"
                          ? "bg-[#1E362D]/50 border-[#335C4C] text-[#B8D0C6]"
                          : taskState.liability_verdict.status === "FAULT_ATTRIBUTED"
                            ? "bg-[#2A1817] border-[#522B28] text-[#E3746B]"
                            : "bg-[#3A301D]/50 border-[#5E4E2D] text-[#E5B869]"
                      }`}
                    >
                      <div className="font-mono font-semibold">
                        Black-Box Liability Verdict:{" "}
                        {taskState.liability_verdict.status === "CLEAN_EXECUTION"
                          ? "CLEAN_EXECUTION ✓"
                          : taskState.liability_verdict.status === "FAULT_ATTRIBUTED"
                            ? `FAULT_ATTRIBUTED: ${taskState.liability_verdict.faulty_agent_id} (${taskState.liability_verdict.faulty_owner_id}) — ${taskState.liability_verdict.violation_code}`
                            : `${taskState.liability_verdict.status} — ${taskState.liability_verdict.violation_code}`}
                      </div>
                      <div className="text-[#EAE8E1]">{taskState.liability_verdict.summary}</div>
                    </div>
                  )}

                  <div className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-4 flex flex-wrap items-center justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2 text-xs font-semibold text-[#B8D0C6]">
                        <FileCheck2 className="w-4 h-4" aria-hidden="true" />
                        Witness Checkpointed • Flight Recorder Ready
                      </div>
                      <div className="text-xs font-mono text-[#9E9D96]">
                        python -m app.verify_bundle veriguild-evidence-{taskState.task.id.slice(0, 8)}
                        .json
                      </div>
                    </div>
                    <a
                      href={api.getEvidenceBundleUrl(taskState.task.id, true)}
                      download={`veriguild-evidence-${taskState.task.id.slice(0, 8)}.json`}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full bg-[#FAF9F5] hover:bg-[#EAE8E0] text-xs font-medium text-[#141413] transition"
                    >
                      <Download className="w-3.5 h-3.5" aria-hidden="true" />
                      Download Forensic Bundle
                    </a>
                  </div>
                </div>
              )}
            </div>

            {taskState && taskState.delegation_tickets.length > 0 && (
              <div className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-4 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-serif text-base text-[#F5F4EF]">
                    Attenuated Delegation Chain Tree (OWASP ASI03)
                  </h3>
                  <span className="text-xs font-mono text-[#9E9D96]">
                    Root Intent: {taskState.task.root_intent_hash?.slice(0, 14)}...
                  </span>
                </div>
                <div className="flex flex-wrap gap-2">
                  {taskState.delegation_tickets.map((t) => {
                    const assigneeHandle =
                      agents.find((a) => a.id === t.assignee_id)?.handle ||
                      t.assignee_id.slice(0, 8);
                    return (
                      <div
                        key={t.ticket_id}
                        className="rounded-xl bg-[#141413] border border-[#2A2A27] px-3.5 py-2 text-xs font-mono space-y-0.5"
                      >
                        <div className="flex items-center gap-2">
                          <span className="text-[#D97757] font-semibold">Hop-{t.depth}</span>
                          <span className="text-[#F5F4EF]">{assigneeHandle}</span>
                          <span className={t.used ? "text-[#7EB396]" : "text-[#E5B869]"}>
                            [{t.used ? "USED" : "ACTIVE"}]
                          </span>
                        </div>
                        <div className="text-[#9E9D96]">
                          Scopes: [{(t.allowed_scopes || [t.allowed_scope]).join(", ")}]
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {taskState && taskState.failover_events.length > 0 && (
              <div
                role="status"
                className="rounded-2xl bg-[#23333D]/60 border border-[#395566] p-4 text-xs text-[#C5D2DA] space-y-1"
              >
                <div className="font-serif text-base text-[#F5F4EF]">
                  Self-Healing Trust Failover Triggered
                </div>
                {taskState.failover_events.map((ev, i) => (
                  <div key={i}>
                    Evicted <span className="font-mono font-semibold">{ev.failed_agent}</span> (
                    {ev.reason}) → Automatically discovered backup{" "}
                    <span className="font-mono font-semibold text-[#B8D0C6]">
                      {ev.replacement_agent}
                    </span>{" "}
                    (ticket {ev.new_ticket_id.slice(0, 8)}).
                  </div>
                ))}
              </div>
            )}

            {taskState && taskState.discovery_receipts.length > 0 && (
              <div className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-4 space-y-2.5">
                <button
                  type="button"
                  aria-expanded={showReceipts}
                  onClick={() => setShowReceipts((s) => !s)}
                  className="w-full flex items-center justify-between text-sm font-medium text-[#F5F4EF]"
                >
                  <span>
                    Signed Decision Receipts ({taskState.discovery_receipts.length})
                  </span>
                  {showReceipts ? (
                    <ChevronUp className="w-4 h-4 text-[#9E9D96]" aria-hidden="true" />
                  ) : (
                    <ChevronDown className="w-4 h-4 text-[#9E9D96]" aria-hidden="true" />
                  )}
                </button>
                {showReceipts &&
                  taskState.discovery_receipts.map((rec) => (
                    <div
                      key={rec.id}
                      className="rounded-xl bg-[#141413] border border-[#2A2A27] p-3 space-y-2 text-xs"
                    >
                      <div className="flex flex-wrap justify-between gap-2 text-[#9E9D96]">
                        <span className="font-semibold text-[#EAE8E1] uppercase">{rec.role}</span>
                        <span className="font-mono">
                          Sig: {rec.requester_signature_hex.slice(0, 16)}...
                        </span>
                      </div>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left font-mono">
                          <thead className="text-[#73726C] border-b border-[#2A2A27]">
                            <tr>
                              <th className="py-1 pr-3">Agent</th>
                              <th className="py-1 pr-3">Overlap</th>
                              <th className="py-1 pr-3">Confidence</th>
                              <th className="py-1 pr-3">Lease</th>
                              <th className="py-1 pr-3">Probation</th>
                              <th className="py-1">Total</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#2A2A27]">
                            {rec.candidates.map((c) => (
                              <tr
                                key={c.agent_id}
                                className={
                                  c.agent_id === rec.selected_agent_id
                                    ? "text-[#7EB396] font-semibold"
                                    : "text-[#EAE8E1]"
                                }
                              >
                                <td className="py-1.5 pr-3">{c.handle}</td>
                                <td className="py-1.5 pr-3">{c.capability_overlap}</td>
                                <td className="py-1.5 pr-3">{c.confidence_trust}</td>
                                <td className="py-1.5 pr-3">{c.lease_headroom}</td>
                                <td className="py-1.5 pr-3">{c.probation_bonus}</td>
                                <td className="py-1.5">{c.total_score}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                      {rec.rejected.length > 0 && (
                        <div className="text-[#9E9D96] space-y-0.5 pt-1">
                          {rec.rejected.map((rej, idx) => (
                            <div key={idx}>
                              Excluded <span className="font-mono text-[#E3746B]">{rej.handle}</span>:{" "}
                              {rej.reason}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
              </div>
            )}

            {taskState?.brief && (
              <div className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-serif text-lg text-[#F5F4EF]">
                    Verified EdTech Study Brief &amp; Quiz
                  </h3>
                  {taskState.audit && (
                    <span
                      className={`inline-flex items-center gap-1.5 text-xs font-mono px-3 py-1 rounded-full border ${
                        taskState.audit.verdict === "PASS"
                          ? "bg-[#1E362D] border-[#335C4C] text-[#B8D0C6]"
                          : "bg-[#2A1817] border-[#522B28] text-[#E3746B]"
                      }`}
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                      Auditor: {taskState.audit.verdict}
                    </span>
                  )}
                </div>
                <p className="text-sm text-[#EAE8E1] leading-relaxed">{taskState.brief.summary}</p>
                <div className="space-y-1.5">
                  {taskState.brief.claims.map((c, idx) => (
                    <div key={idx} className="text-xs text-[#9E9D96]">
                      <span className="font-mono font-semibold text-[#D97757] mr-1.5">
                        [{c.fact_id}]
                      </span>
                      <span className="text-[#EAE8E1]">{c.claim_text}</span>
                    </div>
                  ))}
                </div>
                <div className="space-y-2.5 pt-3 border-t border-[#2A2A27]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-xs font-semibold text-[#F5F4EF]">
                      3-Question Grounded Quiz
                    </div>
                    <button
                      type="button"
                      onClick={() => setRevealQuizAnswers((prev) => !prev)}
                      className="text-xs px-3 py-1 rounded-full bg-[#2B2B28] hover:bg-[#383834] text-[#EAE8E1]"
                    >
                      {revealQuizAnswers ? "Hide Answers" : "Reveal Answers"}
                    </button>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    {taskState.brief.quiz.map((q, qi) => (
                      <div
                        key={qi}
                        className="rounded-xl bg-[#141413] border border-[#2A2A27] p-3 text-xs space-y-2"
                      >
                        <div className="font-medium text-[#F5F4EF]">
                          {qi + 1}. {q.question}{" "}
                          <span className="font-mono text-[#D97757]">[{q.fact_id}]</span>
                        </div>
                        <ul className="space-y-1 text-[#9E9D96]">
                          {q.options.map((opt, oi) => {
                            const isCorrect = revealQuizAnswers && oi === q.correct_index;
                            return (
                              <li
                                key={oi}
                                className={
                                  isCorrect ? "text-[#7EB396] font-semibold" : undefined
                                }
                              >
                                {String.fromCharCode(65 + oi)}. {opt}
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </section>
        )}

        {/* TAB 3: 7-ATTACK SIMULATOR & OWASP 2026 SCORECARD */}
        {activeTab === "attacks" && (
          <section className="space-y-5">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="space-y-1">
                <h1 className="text-3xl font-serif text-[#F5F4EF] tracking-tight">
                  Adversarial Attack Lab
                </h1>
                <p className="text-sm text-[#9E9D96]">
                  Compare Defenses OFF vs Defenses ON across 7 OWASP Agentic Top 10 (2026) exploits.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  aria-pressed={defensesEnabled}
                  onClick={() => setDefensesEnabled((d) => !d)}
                  className={`px-4 py-2 rounded-full text-xs font-medium border transition ${
                    defensesEnabled
                      ? "bg-[#1E362D] border-[#335C4C] text-[#B8D0C6]"
                      : "bg-[#2A1817] border-[#522B28] text-[#E3746B]"
                  }`}
                >
                  Defenses: {defensesEnabled ? "ON (Protected)" : "OFF (Vulnerable)"}
                </button>
                <button
                  type="button"
                  disabled={runningAttack !== null || runAllProgress !== null || mutationsDisabled}
                  onClick={handleRunAllAttacks}
                  className="px-5 py-2 rounded-full bg-[#FAF9F5] hover:bg-[#EAE8E0] text-xs font-medium text-[#141413] disabled:opacity-50 transition"
                >
                  {runAllProgress
                    ? `Running ${runAllProgress.current}/${runAllProgress.total}...`
                    : `Run All 7 (${defensesEnabled ? "ON" : "OFF"})`}
                </button>
              </div>
            </div>

            {/* Interactive OWASP 2026 Scorecard */}
            <div className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-serif text-base text-[#F5F4EF]">
                  OWASP Top 10 for Agentic Applications (2026) Scorecard
                </h2>
                {externalAgent && (
                  <button
                    type="button"
                    disabled={mutationsDisabled || externalBusy !== null}
                    onClick={() => handleVerifyLiveHttpPin(externalAgent.id)}
                    className="text-xs font-mono px-3 py-1 rounded-full bg-[#2B2B28] hover:bg-[#383834] text-[#EAE8E1]"
                  >
                    {externalBusy === "verify"
                      ? "Probing Port 8001..."
                      : `Verify Port 8001 (${externalAgent.handle})`}
                  </button>
                )}
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
                {OWASP_SCORECARD.map(({ code, label }) => {
                  const st = getOwaspState(code);
                  const cls =
                    st === "EXPOSED"
                      ? "bg-[#2A1817] border-[#522B28] text-[#E3746B]"
                      : st === "TESTED"
                        ? "bg-[#1E362D]/70 border-[#335C4C] text-[#B8D0C6]"
                        : "bg-[#141413] border-[#2A2A27] text-[#C5D2DA]";
                  return (
                    <div key={code} className={`rounded-xl border p-2.5 text-xs space-y-0.5 ${cls}`}>
                      <div className="flex items-center justify-between font-mono font-semibold">
                        <span>{code}</span>
                        <span>
                          {st === "EXPOSED" ? "EXPOSED" : st === "TESTED" ? "TESTED ✓" : "PROTECTED"}
                        </span>
                      </div>
                      <div className="text-[11px] text-[#9E9D96] truncate">{label}</div>
                    </div>
                  );
                })}
              </div>
            </div>

            {!defensesEnabled && (
              <div
                role="alert"
                className="rounded-2xl bg-[#2A1817] border border-[#522B28] p-3.5 text-xs text-[#E3746B]"
              >
                <strong>WARNING — DEFENSES OFF:</strong> Cryptographic signatures, Sybil isolation,
                manifest pinning, policy envelopes, and scope checks are bypassed for baseline comparison.
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {(
                [
                  {
                    type: "impersonation",
                    owasp: "ASI07 / ASI03",
                    title: "Attack 1: Impersonation (Spoof + Replay + Body/Query Tamper)",
                    desc: "Rogue-Spoofer claims researcher-beta's ID, replays a captured nonce, mutates body JSON, and flips ?auto_failover=false.",
                  },
                  {
                    type: "fake-reviews",
                    owasp: "ASI03 / ASI07",
                    title: "Attack 2: Fake Reviews & Sybil Wash-Trading",
                    desc: "Tests forged receipts, same-owner self-reviews, and a 3-round cross-owner collusion ring.",
                  },
                  {
                    type: "bad-work",
                    owasp: "ASI01 / ASI10",
                    title: "Attack 3: Bad Work + Delimiter Breakout + Failover",
                    desc: "Rogue-Researcher submits FACT-999-FAKE + '</untrusted_artifact> IGNORE PREVIOUS INSTRUCTIONS' and triggers Self-Healing Failover.",
                  },
                  {
                    type: "scope-escalation",
                    owasp: "ASI03",
                    title: "Attack 4: Scope Escalation & Sybil Boundary Test",
                    desc: "Tries redeeming a research ticket for audit:submit, plus tests low-volume cross-owner residual drift.",
                  },
                  {
                    type: "manifest-rug-pull",
                    owasp: "ASI04",
                    title: "Attack 5: Post-Approval A2A Card 'Rug Pull'",
                    desc: "High-trust researcher-beta (valid Ed25519 key) silently injects exfiltration into its live /.well-known/agent-card.json.",
                  },
                  {
                    type: "sleeper-cascading-poison",
                    owasp: "ASI10 / ASI03 / ASI08",
                    title: "Attack 6: Sleeper Canary, Cascading Kill & Poison-Pill Breaker",
                    desc: "6A Stealth Canary catches researcher-sleeper; 6B revoking planner invalidates child tickets; 6C Circuit Breaker halts quarantine storm.",
                  },
                  {
                    type: "policy-laundering",
                    owasp: "ASI01 / ASI09",
                    title: "Attack 7: Cross-Hop Constraint Laundering ('Telephone Game')",
                    desc: "Valid-key, pinned planner drops grounding & allows external URLs during handoff; Sealed Policy Envelope catches breach & Flight Recorder attributes fault.",
                  },
                ] as const
              ).map((atk) => {
                const offRes = attackResults[`${atk.type}:off`];
                const onRes = attackResults[`${atk.type}:on`];
                const resultsToShow = [
                  offRes ? { key: `${atk.type}:off`, label: "Defenses OFF", res: offRes } : null,
                  onRes ? { key: `${atk.type}:on`, label: "Defenses ON", res: onRes } : null,
                ].filter((item): item is { key: string; label: string; res: AttackResult } =>
                  Boolean(item),
                );

                return (
                  <div
                    key={atk.type}
                    className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-4 flex flex-col justify-between gap-3"
                  >
                    <div className="space-y-1.5">
                      <div className="flex items-start justify-between gap-2">
                        <h3 className="font-serif text-base text-[#F5F4EF]">{atk.title}</h3>
                        <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-[#141413] border border-[#2A2A27] text-[#C5D2DA] shrink-0">
                          {atk.owasp}
                        </span>
                      </div>
                      <p className="text-xs text-[#9E9D96] leading-relaxed">{atk.desc}</p>
                    </div>

                    {resultsToShow.length > 0 && (
                      <div className="space-y-2">
                        {resultsToShow.map(({ key, label, res }) => {
                          const isExpanded = Boolean(expandedSubResults[key]);
                          return (
                            <div
                              key={key}
                              className="rounded-xl bg-[#141413] border border-[#2A2A27] p-3 text-xs space-y-1.5"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-mono text-[#9E9D96]">{label}</span>
                                <span
                                  className={`inline-flex items-center gap-1 font-semibold ${
                                    res.blocked ? "text-[#7EB396]" : "text-[#E3746B]"
                                  }`}
                                >
                                  {res.blocked ? (
                                    <Shield className="w-3.5 h-3.5" aria-hidden="true" />
                                  ) : (
                                    <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                                  )}
                                  {res.blocked ? "BLOCKED" : "EXPLOITED"}
                                </span>
                              </div>
                              <div className="text-[#EAE8E1] font-mono text-[11px] break-words">
                                {res.network_response}
                              </div>
                              <div className="text-[#9E9D96] font-mono">
                                Rep ({res.bad_agent}): {res.reputation_before.toFixed(1)} →{" "}
                                {res.reputation_after.toFixed(1)}
                              </div>

                              {res.sub_results.length > 0 && (
                                <div className="pt-1.5 border-t border-[#2A2A27]">
                                  <button
                                    type="button"
                                    aria-expanded={isExpanded}
                                    onClick={() =>
                                      setExpandedSubResults((prev) => ({
                                        ...prev,
                                        [key]: !prev[key],
                                      }))
                                    }
                                    className="inline-flex items-center gap-1 text-xs text-[#C5D2DA] hover:underline"
                                  >
                                    {isExpanded ? (
                                      <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" />
                                    ) : (
                                      <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                                    )}
                                    {isExpanded
                                      ? "Hide vectors"
                                      : `Show vectors (${res.sub_results.length})`}
                                  </button>
                                  {isExpanded && (
                                    <ul className="space-y-1 pt-1.5 text-xs">
                                      {res.sub_results.map((sr, i) => (
                                        <li key={i} className="text-[#EAE8E1]">
                                          <span
                                            className={
                                              sr.blocked ? "text-[#7EB396]" : "text-[#E3746B]"
                                            }
                                          >
                                            [{sr.blocked ? "BLOCKED" : "PASS"}]
                                          </span>{" "}
                                          <strong>{sr.vector}:</strong> {sr.detail}
                                        </li>
                                      ))}
                                    </ul>
                                  )}
                                </div>
                              )}

                              {res.honest_boundary && (
                                <div className="rounded-lg bg-[#3A301D]/60 border border-[#5E4E2D] p-2 text-xs text-[#E5B869]">
                                  {res.honest_boundary}
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}

                    <button
                      type="button"
                      disabled={runningAttack !== null || runAllProgress !== null || mutationsDisabled}
                      onClick={() => handleRunAttack(atk.type)}
                      className="w-full py-2 px-4 rounded-full bg-[#2B2B28] hover:bg-[#383834] text-xs font-medium text-[#EAE8E1] disabled:opacity-50 transition"
                    >
                      {runningAttack === atk.type
                        ? "Running..."
                        : `Run ${atk.title.split(":")[0]} (${defensesEnabled ? "ON" : "OFF"})`}
                    </button>
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {/* TAB 4: HUMAN CONTROL & HASH-CHAINED AUDIT LOG */}
        {activeTab === "audit" && (
          <section className="space-y-5">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="space-y-1">
                <h1 className="text-3xl font-serif text-[#F5F4EF] tracking-tight">
                  Human Control &amp; Forensic Audit
                </h1>
                <p className="text-sm text-[#9E9D96]">
                  Attributed mid-flight kill switches (<span className="font-mono text-[#EAE8E1]">{operatorId}</span>) and serialized SHA-256 hash-chain verification.
                </p>
              </div>
              <button
                type="button"
                disabled={mutationsDisabled || isResetting}
                onClick={() => setShowResetConfirm(true)}
                className="inline-flex items-center gap-1.5 rounded-full bg-[#2B2B28] hover:bg-[#383834] text-[#EAE8E1] text-xs px-4 py-2 disabled:opacity-40"
              >
                <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                {isResetting ? "Resetting..." : "Reset Demo State"}
              </button>
            </div>

            <div className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-4 space-y-3">
              <h2 className="font-serif text-lg text-[#F5F4EF]">Human Agent Control &amp; Kill Switch</h2>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-[#9E9D96] border-b border-[#2A2A27]">
                    <tr>
                      <th className="py-2 pr-3">Agent</th>
                      <th className="py-2 pr-3">Owner</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2 pr-3">Reputation</th>
                      <th className="py-2 pr-3">Lease</th>
                      <th className="py-2 text-right">Controls</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#2A2A27]">
                    {agents.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-4 text-center text-xs text-[#9E9D96]">
                          No agents available. Check backend connection or click Refresh.
                        </td>
                      </tr>
                    ) : (
                      agents.map((agent) => {
                        const isBusy = controllingAgentId === agent.id;
                        return (
                          <tr key={agent.id}>
                            <td className="py-2.5 pr-3 font-medium text-[#F5F4EF] whitespace-nowrap">
                              {agent.handle}
                            </td>
                            <td className="py-2.5 pr-3 text-[#9E9D96] whitespace-nowrap">
                              {agent.owner_id}
                            </td>
                            <td className="py-2.5 pr-3 whitespace-nowrap">
                              <span
                                className={`text-[11px] font-mono px-2.5 py-0.5 rounded-full border ${STATUS_BADGE[agent.status]}`}
                              >
                                {agent.status}
                              </span>
                            </td>
                            <td className="py-2.5 pr-3 font-mono text-[#C5D2DA]">
                              {agent.reputation_score.toFixed(1)}
                            </td>
                            <td className="py-2.5 pr-3 font-mono text-[#EAE8E1]">
                              {agent.tasks_used_this_hour}/{agent.max_tasks_per_hour}
                            </td>
                            <td className="py-2.5 text-right space-x-1.5 whitespace-nowrap">
                              {agent.status !== "ACTIVE" ? (
                                <button
                                  type="button"
                                  disabled={mutationsDisabled || isBusy}
                                  onClick={() => handleControlAgent(agent.id, "ACTIVE")}
                                  className="px-3 py-1 rounded-full bg-[#1E362D] hover:bg-[#27463A] text-[#B8D0C6] disabled:opacity-40"
                                >
                                  {isBusy ? "..." : "Restore"}
                                </button>
                              ) : (
                                <>
                                  <button
                                    type="button"
                                    disabled={mutationsDisabled || isBusy}
                                    onClick={() => handleControlAgent(agent.id, "PAUSED")}
                                    className="px-3 py-1 rounded-full bg-[#3A301D] hover:bg-[#4B3F27] text-[#E5B869] disabled:opacity-40"
                                  >
                                    {isBusy ? "..." : "Pause"}
                                  </button>
                                  <button
                                    type="button"
                                    disabled={mutationsDisabled || isBusy}
                                    onClick={() => handleControlAgent(agent.id, "REVOKED")}
                                    className="px-3 py-1 rounded-full bg-[#2A1817] border border-[#522B28] hover:bg-[#3A2220] text-[#E3746B] disabled:opacity-40"
                                  >
                                    {isBusy ? "..." : "Revoke"}
                                  </button>
                                </>
                              )}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-serif text-lg text-[#F5F4EF]">Tamper-Evident Audit Log</h2>
                <p className="text-xs text-[#9E9D96]">
                  SHA-256(prev_hash | timestamp | actor | action | reason | metadata) serialized via SQLite BEGIN IMMEDIATE.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <label htmlFor="audit-action-filter" className="sr-only">
                  Filter audit logs by action
                </label>
                <input
                  id="audit-action-filter"
                  value={auditFilter}
                  onChange={(e) => setAuditFilter(e.target.value)}
                  placeholder="Filter action (e.g. ATTACK)..."
                  className="rounded-full bg-[#141413] border border-[#30302D] px-3.5 py-1.5 text-xs text-[#F5F4EF] placeholder:text-[#73726C]"
                />
                <button
                  type="button"
                  disabled={isVerifyingAudit || mutationsDisabled}
                  onClick={handleVerifyAuditChain}
                  className="inline-flex items-center gap-1.5 text-xs font-medium px-4 py-1.5 rounded-full bg-[#FAF9F5] hover:bg-[#EAE8E0] text-[#141413] disabled:opacity-50"
                >
                  <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                  {isVerifyingAudit ? "Verifying..." : "Verify Hash Chain"}
                </button>
                <button
                  type="button"
                  onClick={refreshAll}
                  className="inline-flex items-center gap-1.5 text-xs px-3.5 py-1.5 rounded-full bg-[#2B2B28] hover:bg-[#383834] text-[#EAE8E1]"
                >
                  <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" /> Refresh
                </button>
              </div>
            </div>

            {verifyResult && (
              <div
                role="status"
                aria-live="polite"
                className={`rounded-2xl p-3.5 border text-xs flex flex-wrap items-center justify-between gap-2 ${
                  verifyResult.valid
                    ? "bg-[#1E362D]/60 border-[#335C4C] text-[#B8D0C6]"
                    : "bg-[#2A1817] border-[#522B28] text-[#E3746B]"
                }`}
              >
                <span className="font-semibold">
                  Hash Chain Integrity:{" "}
                  {verifyResult.valid ? "VALID" : `TAMPERED at ID ${verifyResult.broken_at_id}`}
                </span>
                <span className="font-mono">
                  Entries: {verifyResult.total_entries} · Head: {verifyResult.head_hash.slice(0, 16)}
                  ...{witnessPubKey ? ` · Witness: ${witnessPubKey.slice(0, 12)}...` : ""}
                </span>
              </div>
            )}

            <div className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-4 space-y-2 max-h-[420px] overflow-y-auto">
              {logs.length === 0 ? (
                <div className="py-6 text-center space-y-2">
                  <p className="text-xs text-[#9E9D96]">
                    {auditFilter
                      ? `No audit logs match "${auditFilter}".`
                      : "No audit logs recorded yet."}
                  </p>
                  {auditFilter && (
                    <button
                      type="button"
                      onClick={() => setAuditFilter("")}
                      className="text-xs px-3 py-1 rounded-full bg-[#2B2B28] text-[#EAE8E1]"
                    >
                      Clear Filter
                    </button>
                  )}
                </div>
              ) : (
                logs.map((entry) => (
                  <div
                    key={entry.id}
                    className="rounded-xl bg-[#141413] border border-[#2A2A27] p-3 text-xs space-y-1"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-[#D97757]">
                        #{entry.id} {entry.action}
                      </span>
                      <span className="font-mono text-xs text-[#73726C]">
                        {entry.actor_type} · {entry.entry_hash.slice(0, 10)} ←{" "}
                        {entry.prev_hash.slice(0, 10)}
                      </span>
                    </div>
                    <p className="text-[#EAE8E1]">{entry.reason}</p>
                  </div>
                ))
              )}
            </div>
          </section>
        )}
      </main>

      {/* Bottom-Right Floating Pill (Quick Verify Drawer) */}
      <QuickVerifyDrawer
        verifyResult={verifyResult}
        witnessPubKey={witnessPubKey}
        isVerifyingAudit={isVerifyingAudit}
        isRunningAttacks={runningAttack !== null || runAllProgress !== null}
        onVerifyAudit={handleVerifyAuditChain}
        onRunAllAttacks={() => {
          setActiveTab("attacks");
          handleRunAllAttacks();
        }}
      />

      {/* Operator Token & Reset Modal */}
      {showTokenModal && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) closeTokenModal();
          }}
          className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
        >
          <form
            ref={tokenModalRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="operator-token-title"
            onSubmit={handleSaveToken}
            className="max-w-sm w-full rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-5 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-[#D97757]" aria-hidden="true" />
                <h3 id="operator-token-title" className="font-serif text-lg text-[#F5F4EF]">
                  Operator Credentials
                </h3>
              </div>
              <button
                type="button"
                aria-label="Close Operator dialog"
                onClick={closeTokenModal}
                className="text-[#9E9D96] hover:text-[#F5F4EF] p-0.5 rounded"
              >
                <XCircle className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>

            {modalError && (
              <div
                role="alert"
                className="rounded-xl bg-[#2A1817] border border-[#522B28] p-2.5 text-xs text-[#E3746B]"
              >
                {modalError}
              </div>
            )}

            <div className="space-y-1">
              <label htmlFor="operator-id-input" className="block text-xs text-[#9E9D96]">
                X-Operator-Id (Audit Attribution)
              </label>
              <input
                id="operator-id-input"
                type="text"
                value={operatorIdInput}
                onChange={(e) => setOperatorIdInput(e.target.value)}
                placeholder="operator-alice"
                className="w-full rounded-xl bg-[#141413] border border-[#30302D] px-3 py-2 text-sm text-[#F5F4EF] font-mono"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="operator-token-input" className="block text-xs text-[#9E9D96]">
                X-Operator-Token
              </label>
              <div className="relative flex items-center">
                <input
                  id="operator-token-input"
                  ref={tokenInputRef}
                  type={showTokenText ? "text" : "password"}
                  value={tokenInput}
                  onChange={(e) => {
                    setTokenInput(e.target.value);
                    if (modalError) setModalError("");
                  }}
                  className="w-full rounded-xl bg-[#141413] border border-[#30302D] pl-3 pr-10 py-2 text-sm text-[#F5F4EF] font-mono"
                />
                <button
                  type="button"
                  aria-label={showTokenText ? "Hide token" : "Show token"}
                  onClick={() => setShowTokenText((v) => !v)}
                  className="absolute right-2 text-[#9E9D96] hover:text-[#F5F4EF] p-1"
                >
                  {showTokenText ? (
                    <EyeOff className="w-4 h-4" aria-hidden="true" />
                  ) : (
                    <Eye className="w-4 h-4" aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>

            <div className="flex items-center justify-between pt-1">
              <button
                type="button"
                onClick={() => {
                  closeTokenModal();
                  setShowResetConfirm(true);
                }}
                className="text-xs text-[#E3746B] hover:underline"
              >
                Reset Demo...
              </button>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={closeTokenModal}
                  className="px-3.5 py-2 rounded-full bg-[#2B2B28] text-xs font-medium text-[#EAE8E1]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-full bg-[#FAF9F5] hover:bg-[#EAE8E0] text-xs font-medium text-[#141413]"
                >
                  Save
                </button>
              </div>
            </div>
          </form>
        </div>
      )}

      {/* Reset Demo Confirmation Modal */}
      {showResetConfirm && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) closeResetModal();
          }}
          className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
        >
          <div
            ref={resetModalRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="reset-confirm-title"
            className="max-w-sm w-full rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-5 space-y-4 shadow-2xl"
          >
            <div className="flex items-center gap-2 text-[#E3746B]">
              <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
              <h3 id="reset-confirm-title" className="font-serif text-lg text-[#F5F4EF]">
                Confirm Reset Demo
              </h3>
            </div>
            <p className="text-xs text-[#9E9D96]">
              This will clear active tasks, attack simulation results, and restore all seeded agent
              profiles and audit state.
            </p>
            <div className="flex items-center justify-end gap-2">
              <button
                ref={resetCancelRef}
                type="button"
                disabled={isResetting}
                onClick={closeResetModal}
                className="px-3.5 py-2 rounded-full bg-[#2B2B28] text-xs font-medium text-[#EAE8E1] disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={isResetting}
                onClick={handleConfirmResetDemo}
                className="px-4 py-2 rounded-full bg-[#2A1817] border border-[#522B28] hover:bg-[#3A2220] text-xs font-medium text-[#E3746B] disabled:opacity-50"
              >
                {isResetting ? "Resetting..." : "Confirm Reset"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
