import { useState } from "react";
import { Check, Copy, ShieldCheck, Terminal, X } from "lucide-react";
import type { AuditVerifyResult } from "../api/client";

interface Props {
  verifyResult: AuditVerifyResult | null;
  witnessPubKey: string;
  isVerifyingAudit: boolean;
  isRunningAttacks: boolean;
  onVerifyAudit: () => void;
  onRunAllAttacks: () => void;
}

export function QuickVerifyDrawer({
  verifyResult,
  witnessPubKey,
  isVerifyingAudit,
  isRunningAttacks,
  onVerifyAudit,
  onRunAllAttacks,
}: Props) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);

  const cliCmd = "python -m app.verify_bundle bundle.json";

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(cliCmd);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // ignore clipboard errors in restricted contexts
    }
  };

  return (
    <div className="fixed bottom-5 right-5 z-40 flex flex-col items-end gap-2.5">
      {open && (
        <div
          role="dialog"
          aria-label="Quick Verify Drawer"
          className="w-80 sm:w-96 rounded-2xl bg-[#1C1C1A] border border-[#2A2A27] p-4 shadow-2xl space-y-3"
        >
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-[#D97757]" aria-hidden="true" />
              <span className="font-serif text-base text-[#F5F4EF]">Quick Verify</span>
            </div>
            <button
              type="button"
              aria-label="Close Quick Verify drawer"
              onClick={() => setOpen(false)}
              className="text-[#9E9D96] hover:text-[#F5F4EF] p-1 rounded-lg"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>

          <div className="rounded-xl bg-[#141413] border border-[#2A2A27] p-3 space-y-1.5 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-[#9E9D96]">Audit Hash Chain</span>
              <span
                className={`font-mono font-semibold ${
                  verifyResult === null
                    ? "text-[#9E9D96]"
                    : verifyResult.valid
                      ? "text-[#7EB396]"
                      : "text-[#E3746B]"
                }`}
              >
                {verifyResult === null
                  ? "Not checked"
                  : verifyResult.valid
                    ? `VALID (${verifyResult.total_entries})`
                    : `TAMPERED #${verifyResult.broken_at_id}`}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#9E9D96]">Witness Notary</span>
              <span className="font-mono text-[#EAE8E1]">
                {witnessPubKey ? `${witnessPubKey.slice(0, 12)}...` : "Loading..."}
              </span>
            </div>
          </div>

          <div className="rounded-xl bg-[#141413] border border-[#2A2A27] p-2.5 flex items-center justify-between gap-2">
            <code className="text-[11px] font-mono text-[#C5D2DA] truncate">{cliCmd}</code>
            <button
              type="button"
              onClick={handleCopy}
              className="shrink-0 inline-flex items-center gap-1 rounded-full bg-[#2B2B28] hover:bg-[#383834] text-[#EAE8E1] px-2.5 py-1 text-[11px]"
            >
              {copied ? (
                <>
                  <Check className="w-3 h-3 text-[#7EB396]" aria-hidden="true" /> Copied
                </>
              ) : (
                <>
                  <Copy className="w-3 h-3" aria-hidden="true" /> Copy
                </>
              )}
            </button>
          </div>

          <div className="flex items-center justify-between gap-2 pt-1">
            <button
              type="button"
              disabled={isVerifyingAudit}
              onClick={onVerifyAudit}
              className="flex-1 rounded-full bg-[#2B2B28] hover:bg-[#3A3A37] text-[#EAE8E1] text-xs font-medium py-2 px-3 disabled:opacity-40 transition"
            >
              {isVerifyingAudit ? "Checking..." : "Check Audit"}
            </button>
            <button
              type="button"
              disabled={isRunningAttacks}
              onClick={onRunAllAttacks}
              className="flex-1 rounded-full bg-[#FAF9F5] hover:bg-[#EAE8E0] text-[#141413] text-xs font-medium py-2 px-3 disabled:opacity-40 transition"
            >
              {isRunningAttacks ? "Running..." : "Run All 7 Attacks"}
            </button>
          </div>
        </div>
      )}

      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="rounded-xl bg-[#222220] border border-[#383834] px-4 py-2.5 text-sm text-[#F5F4EF] shadow-lg hover:bg-[#2C2C29] flex items-center gap-2 transition"
      >
        <Terminal className="w-4 h-4 text-[#D97757]" aria-hidden="true" />
        <span>Quick Verify</span>
      </button>
    </div>
  );
}
