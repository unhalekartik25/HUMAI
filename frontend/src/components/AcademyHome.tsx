import { useState } from "react";

export type WorkspaceTabId = "home" | "network" | "task" | "attacks" | "audit";

export function TerracottaStarburst({ className = "w-5 h-5" }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden="true">
      {Array.from({ length: 10 }).map((_, idx) => {
        const angle = idx * 36;
        return (
          <rect
            key={idx}
            x="14.9"
            y="3"
            width="2.2"
            height="9.5"
            rx="1.1"
            fill="#D97757"
            transform={`rotate(${angle} 16 16)`}
          />
        );
      })}
      <circle cx="16" cy="16" r="2.6" fill="#D97757" />
    </svg>
  );
}

function DecagonBadge({
  bgHex,
  variant,
}: {
  bgHex: string;
  variant: "pipeline" | "agents" | "teamwork" | "attacks" | "recorder" | "control";
}) {
  // 10-sided regular decagon centered at (32, 32), r=28
  const points = Array.from({ length: 10 })
    .map((_, i) => {
      const a = (Math.PI / 5) * i - Math.PI / 2;
      return `${(32 + 28 * Math.cos(a)).toFixed(1)},${(32 + 28 * Math.sin(a)).toFixed(1)}`;
    })
    .join(" ");

  return (
    <svg viewBox="0 0 64 64" className="w-16 h-16 drop-shadow-sm" aria-hidden="true">
      <polygon points={points} fill={bgHex} />
      {variant === "pipeline" && (
        <g stroke="#1C1C1A" strokeWidth="1.8" fill="none" strokeLinecap="round" strokeLinejoin="round">
          <path d="M32 19L42 23.5V31.5C42 38 37.7 43 32 45C26.3 43 22 38 22 31.5V23.5L32 19Z" />
          <path d="M28 32L31 35L36.5 29" stroke="#D97757" strokeWidth="2.1" />
        </g>
      )}
      {variant === "agents" && (
        <g stroke="#1C1C1A" strokeWidth="1.8" fill="none" strokeLinecap="round">
          <circle cx="32" cy="24" r="4" />
          <circle cx="23" cy="39" r="3.2" />
          <circle cx="41" cy="39" r="3.2" />
          <path d="M30 27.5L24.5 36M34 27.5L39.5 36M26.5 39H37.5" stroke="#D97757" />
        </g>
      )}
      {variant === "teamwork" && (
        <g stroke="#1C1C1A" strokeWidth="1.8" fill="none" strokeLinecap="round" strokeLinejoin="round">
          <rect x="21" y="21" width="9" height="9" rx="2" />
          <rect x="34" y="34" width="9" height="9" rx="2" />
          <path d="M30 25.5H38.5V34" stroke="#D97757" />
        </g>
      )}
      {variant === "attacks" && (
        <g stroke="#1C1C1A" strokeWidth="1.8" fill="none" strokeLinecap="round" strokeLinejoin="round">
          <path d="M22 25L29 32L22 39" />
          <line x1="31" y1="39" x2="42" y2="39" stroke="#D97757" strokeWidth="2" />
        </g>
      )}
      {variant === "recorder" && (
        <g stroke="#1C1C1A" strokeWidth="1.8" fill="none" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="32" cy="32" r="10" />
          <polygon points="32,25 35,32 32,39 29,32" fill="#D97757" stroke="#1C1C1A" strokeWidth="1.2" />
        </g>
      )}
      {variant === "control" && (
        <g stroke="#1C1C1A" strokeWidth="1.8" fill="none" strokeLinecap="round">
          <line x1="23" y1="26" x2="41" y2="26" />
          <circle cx="35" cy="26" r="2.5" fill="#D97757" />
          <line x1="23" y1="38" x2="41" y2="38" />
          <circle cx="28" cy="38" r="2.5" fill="#FAF9F5" />
        </g>
      )}
    </svg>
  );
}

interface AcademyHomeProps {
  defendedScore: number;
  onNavigate: (tab: WorkspaceTabId, opts?: { focusBundle?: boolean; packId?: string }) => void;
}

export function AcademyHome({ defendedScore, onNavigate }: AcademyHomeProps) {
  const [commandInput, setCommandInput] = useState("");

  const handleCommandSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const q = commandInput.trim().toLowerCase();
    if (!q) {
      onNavigate("task");
      return;
    }
    if (
      q.includes("rug") ||
      q.includes("attack") ||
      q.includes("launder") ||
      q.includes("sybil") ||
      q.includes("spoof") ||
      q.includes("owasp")
    ) {
      onNavigate("attacks");
      return;
    }
    if (
      q.includes("kill") ||
      q.includes("audit") ||
      q.includes("witness") ||
      q.includes("revoke") ||
      q.includes("verify")
    ) {
      onNavigate("audit");
      return;
    }
    if (q.includes("agent") || q.includes("canary") || q.includes("8001") || q.includes("card")) {
      onNavigate("network");
      return;
    }
    const packId = q.includes("newton")
      ? "newtons_laws"
      : q.includes("industrial")
        ? "industrial_rev"
        : "photosynthesis";
    onNavigate("task", { packId });
  };

  const deckCards: Array<{
    id: string;
    title: string;
    desc: string;
    cta: string;
    headerHex: string;
    badgeHex: string;
    variant: "agents" | "teamwork" | "attacks" | "recorder" | "control";
    tiltClass: string;
    targetTab: WorkspaceTabId;
    focusBundle?: boolean;
  }> = [
    {
      id: "agents",
      title: "Agent Profiles",
      desc: "Ed25519 keys, A2A Manifest Pins & Port 8001 live peer",
      cta: "Inspect fleet →",
      headerHex: "#5A3A2D",
      badgeHex: "#D8C3B4",
      variant: "agents",
      tiltClass: "lg:-rotate-[3.5deg] lg:translate-y-3",
      targetTab: "network",
    },
    {
      id: "teamwork",
      title: "3-Agent Teamwork",
      desc: "Sealed Policy Envelopes, SVG flow & Self-Healing Failover",
      cta: "Open pipeline →",
      headerHex: "#2A4556",
      badgeHex: "#C5D2DA",
      variant: "teamwork",
      tiltClass: "lg:-rotate-[1.7deg] lg:translate-y-1",
      targetTab: "task",
    },
    {
      id: "attacks",
      title: "Attack Simulator",
      desc: "7 OWASP 2026 exploits with Defenses ON / OFF proof",
      cta: "Launch lab →",
      headerHex: "#413F65",
      badgeHex: "#C7C6D9",
      variant: "attacks",
      tiltClass: "lg:rotate-0",
      targetTab: "attacks",
    },
    {
      id: "recorder",
      title: "Flight Recorder",
      desc: "Zero-DB forensic bundles & Black-Box liability verdicts",
      cta: "View verdicts →",
      headerHex: "#1E4D3E",
      badgeHex: "#B8D0C6",
      variant: "recorder",
      tiltClass: "lg:rotate-[1.7deg] lg:translate-y-1",
      targetTab: "task",
      focusBundle: true,
    },
    {
      id: "control",
      title: "Human Control",
      desc: "Mid-task cascading kill switch, hash logs & Canary probes",
      cta: "Open console →",
      headerHex: "#444137",
      badgeHex: "#CECBBF",
      variant: "control",
      tiltClass: "lg:rotate-[3.5deg] lg:translate-y-3",
      targetTab: "audit",
    },
  ];

  const progressPct = Math.round((defendedScore / 7) * 100);

  return (
    <div className="relative max-w-5xl mx-auto pt-8 pb-16 px-2">
      {/* Subtle Center Geometric Polygon Silhouette Backdrop */}
      <svg
        viewBox="0 0 960 540"
        aria-hidden="true"
        className="pointer-events-none fixed inset-x-0 top-16 mx-auto w-full max-w-5xl h-[540px] opacity-90 -z-10"
      >
        <polygon points="80,520 260,180 440,340 620,120 880,520" fill="#151513" />
        <polygon points="0,540 190,290 360,410 530,240 740,420 960,260 960,540" fill="#121210" />
      </svg>

      {/* 1. Centered Editorial Serif Greeting */}
      <div className="text-center space-y-3 mb-7">
        <h1 className="text-4xl md:text-5xl font-serif font-normal tracking-tight text-[#F5F4EF]">
          VeriGuild Control Plane
        </h1>
        <p className="text-sm md:text-base text-[#9E9D96] max-w-xl mx-auto">
          Zero-Trust Runtime Security, Sealed Policy Envelopes &amp; Offline Forensic Flight Recorder.
        </p>
      </div>

      {/* 2. Centered Pill Quick-Action Command Bar */}
      <form
        onSubmit={handleCommandSubmit}
        className="max-w-2xl mx-auto rounded-full bg-[#1E1E1C] border border-[#32322F] px-5 py-2 flex items-center justify-between gap-3 shadow-sm mb-11 focus-within:border-[#D97757]/70 transition"
      >
        <label htmlFor="quick-command-input" className="sr-only">
          Quick security command or workspace jump
        </label>
        <input
          id="quick-command-input"
          type="text"
          value={commandInput}
          onChange={(e) => setCommandInput(e.target.value)}
          placeholder="Run Photosynthesis study brief, test Port 8001 Rug Pull, or verify attacks..."
          className="w-full bg-transparent text-sm text-[#F5F4EF] placeholder-[#73726C] focus:outline-none"
        />
        <button
          type="submit"
          className="shrink-0 rounded-full bg-[#343431] hover:bg-[#42423E] text-[#EAE8E1] text-xs font-medium px-4 py-1.5 transition"
        >
          Run ↑
        </button>
      </form>

      {/* 3. Featured Horizontal Strip — Live pipeline */}
      <section aria-labelledby="live-pipeline-heading" className="mb-10">
        <h2
          id="live-pipeline-heading"
          className="text-xl font-serif text-[#F5F4EF] mb-3 tracking-tight"
        >
          Live pipeline
        </h2>
        <div className="rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] overflow-hidden flex flex-col sm:flex-row">
          <div className="sm:w-56 bg-[#5A3A2D] p-5 relative flex items-center justify-center min-h-[156px]">
            <div className="absolute top-3 left-3 bg-[#141413]/85 rounded-full px-2.5 py-1 flex items-center gap-2 border border-[#2A2A27]">
              <span className="text-[11px] font-mono text-[#F5F4EF]">{defendedScore} / 7</span>
              <span className="w-10 h-1 rounded-full bg-[#2E2E2B] overflow-hidden">
                <span
                  className="block h-full bg-[#D8C3B4] transition-all"
                  style={{ width: `${Math.max(18, progressPct)}%` }}
                />
              </span>
            </div>
            <DecagonBadge bgHex="#D8C3B4" variant="pipeline" />
          </div>

          <div className="flex-1 p-6 flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1.5">
              <h3 className="text-xl font-serif text-[#F5F4EF]">Verifiable 3-Agent Pipeline</h3>
              <p className="text-sm text-[#9E9D96]">
                EdTech · Policy Envelope Sealed · Offline Flight Recorder Ready
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("task")}
              className="rounded-full bg-[#FAF9F5] hover:bg-[#EAE8E0] text-[#141413] text-sm font-medium px-5 py-2 transition"
            >
              Continue
            </button>
          </div>
        </div>
      </section>

      {/* 4. Fanned 5-Card Interactive Deck */}
      <section aria-labelledby="explore-modules-heading">
        <h2
          id="explore-modules-heading"
          className="text-xl font-serif text-[#F5F4EF] mt-10 mb-7 text-center tracking-tight"
        >
          Explore security modules
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:flex lg:justify-center lg:items-stretch lg:gap-3 gap-4">
          {deckCards.map((card) => (
            <button
              key={card.id}
              type="button"
              onClick={() => onNavigate(card.targetTab, { focusBundle: card.focusBundle })}
              className={`group text-left rounded-2xl overflow-hidden bg-[#1C1C1A] border border-[#2B2B28] hover:border-[#464642] cursor-pointer transition-all duration-300 lg:w-48 flex flex-col justify-between hover:rotate-0 hover:-translate-y-2 hover:z-10 ${card.tiltClass}`}
            >
              <div>
                <div
                  className="h-28 flex items-center justify-center p-4"
                  style={{ backgroundColor: card.headerHex }}
                >
                  <DecagonBadge bgHex={card.badgeHex} variant={card.variant} />
                </div>
                <div className="p-4 space-y-1.5">
                  <h3 className="text-base font-serif text-[#F5F4EF] leading-snug">{card.title}</h3>
                  <p className="text-xs text-[#9E9D96] leading-relaxed">{card.desc}</p>
                </div>
              </div>
              <div className="px-4 pb-4 pt-1">
                <span className="inline-block rounded-full bg-[#2A2A27] group-hover:bg-[#343431] text-[#EAE8E1] text-[11px] font-medium px-2.5 py-1 transition">
                  {card.cta}
                </span>
              </div>
            </button>
          ))}
        </div>
      </section>
    </div>
  );
}
