import React, { useState } from 'react';
import { Cpu, Layers, Download, Copy, Check } from 'lucide-react';
import type { LedgerTelemetry } from '../lib/stellar';

export interface TelemetryStats {
  proveMs: number | null;
  mlDsaSignMs: number | null;
  settleCpu: number | null;
  withdrawCpu: number | null;
  commitQuoteCpu: number | null;
  depositCpu: number | null;
}

interface TelemetryPanelProps {
  stats: TelemetryStats;
  ledger: LedgerTelemetry | null;
  onDownloadReceipt: () => void;
}

const CPU_LIMIT = 100_000_000;

export const TelemetryPanel: React.FC<TelemetryPanelProps> = ({
  stats,
  ledger,
  onDownloadReceipt,
}) => {
  const [deskCount, setDeskCount] = useState(100);
  const [copied, setCopied] = useState(false);

  const legacyReserveXlm = deskCount * 2.0;
  const deskSliderPct = ((deskCount - 2) / (1000 - 2)) * 100;

  const bars = [
    {
      label: 'settle_rfq · BN254 Groth16 (22k) + 20x Poseidon + RedStone',
      cpu: stats.settleCpu,
      accent: 'bg-[#cbd2de]',
    },
    {
      label: 'withdraw_margin · ML-DSA-65 + Depth-10 Path + CAP-84 M…',
      cpu: stats.withdrawCpu,
      accent: 'bg-[#94a3b8]',
    },
    {
      label: 'deposit_margin · CAP-84 W… SAC + Hiding salt_comm + Tree',
      cpu: stats.depositCpu,
      accent: 'bg-[#768396]',
    },
    {
      label: 'commit_quote · ML-DSA-65 (3,309B) + Per-Epoch Quote Tree',
      cpu: stats.commitQuoteCpu,
      accent: 'bg-[#5c6778]',
    },
  ];

  const handleCopyVerify = () => {
    void navigator.clipboard?.writeText('npm run verify -- scripts/reference-receipt.json');
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <section className="veil-stage rounded-2xl overflow-hidden veil-enter">
      <div className="grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-white/[0.06]">
        {/* CPU Budget Bars */}
        <div className="lg:col-span-2 p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-5">
            <div className="flex items-center gap-2">
              <Cpu className="h-4 w-4 text-[#98a1b0]" />
              <h3 className="text-[14px] font-medium text-[#e4e7ec] tracking-tight">
                Soroban Protocol 30 CPU Budget
              </h3>
            </div>
            <div className="flex items-center gap-3 font-mono text-[11px] text-[#98a1b0] tabular-nums">
              <span>Prove {stats.proveMs !== null ? `${stats.proveMs}ms` : '—'}</span>
              <span className="text-[#4a5260]">·</span>
              <span>ML-DSA-65 {stats.mlDsaSignMs !== null ? `${stats.mlDsaSignMs}ms` : '~16ms'}</span>
            </div>
          </div>

          <div className="space-y-4">
            {bars.map((bar) => {
              const pct = bar.cpu ? Math.min(100, (bar.cpu / CPU_LIMIT) * 100) : 0;
              return (
                <div key={bar.label}>
                  <div className="flex justify-between gap-2 text-xs mb-1.5">
                    <span className="text-[#a6aebc] truncate">{bar.label}</span>
                    <span className="font-mono text-[#dce1ea] tabular-nums shrink-0">
                      {bar.cpu ? `${(bar.cpu / 1e6).toFixed(2)}M (${pct.toFixed(1)}%)` : '—'}
                    </span>
                  </div>
                  <div className="relative h-1.5 rounded-full bg-white/[0.07] overflow-hidden">
                    <div className="absolute inset-y-0 left-1/4 w-px bg-[#0a0c10]/60" />
                    <div className="absolute inset-y-0 left-1/2 w-px bg-[#0a0c10]/60" />
                    <div className="absolute inset-y-0 left-3/4 w-px bg-[#0a0c10]/60" />
                    <div
                      className={`h-full rounded-full transition-all duration-500 ${bar.accent}`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          <div className="mt-6 pt-4 border-t border-white/[0.06] flex flex-wrap items-center justify-between gap-3">
            <button
              onClick={handleCopyVerify}
              className="inline-flex items-center gap-2 rounded-lg border border-white/[0.07] bg-[#0b0e13] px-3 py-1.5 font-mono text-[11px] text-[#a6aebc] hover:border-white/[0.15] hover:text-[#e4e7ec] transition max-w-full"
            >
              {copied ? (
                <Check className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
              ) : (
                <Copy className="h-3.5 w-3.5 text-[#7c8594] shrink-0" />
              )}
              <span className="truncate">npm run verify -- scripts/reference-receipt.json</span>
            </button>

            <button
              onClick={onDownloadReceipt}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.09] bg-white/[0.03] px-3 py-1.5 text-xs font-medium text-[#cbd2de] hover:bg-white/[0.07] hover:text-[#e4e7ec] transition shrink-0"
            >
              <Download className="h-3.5 w-3.5" />
              Export Receipt JSON
            </button>
          </div>
        </div>

        {/* CAP-84 W... Reserve Savings */}
        <div className="p-5 sm:p-6 flex flex-col justify-between bg-[#0c0f14]/60">
          <div>
            <div className="flex items-center gap-2 mb-5">
              <Layers className="h-4 w-4 text-[#98a1b0]" />
              <h3 className="text-[14px] font-medium text-[#e4e7ec] tracking-tight">
                CAP-84 W… Reserve Savings
              </h3>
            </div>

            <div className="flex justify-between items-baseline text-xs mb-3">
              <span className="text-[#98a1b0]">Institutional Desks</span>
              <span className="font-mono text-sm font-medium text-[#e4e7ec] tabular-nums">
                {deskCount}
              </span>
            </div>
            <input
              type="range"
              min={2}
              max={1000}
              step={2}
              value={deskCount}
              onChange={(e) => setDeskCount(Number(e.target.value))}
              style={{ '--slider-pct': `${deskSliderPct}%` } as React.CSSProperties}
              className="veil-slider"
            />
            <div className="mt-2 flex justify-between font-mono text-[11px] text-[#7c8594]">
              <span>2</span>
              <span>500</span>
              <span>1,000 desks</span>
            </div>
          </div>

          <div className="mt-6 pt-4 border-t border-white/[0.06] space-y-2.5 font-mono text-xs tabular-nums">
            <div className="flex justify-between">
              <span className="text-[#8d96a6] font-sans">Legacy Accounts</span>
              <span className="text-[#7c8594] line-through">
                {legacyReserveXlm.toLocaleString()} XLM
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-[#cbd2de] font-sans">VEIL-30 CAP-84</span>
              <span className="text-emerald-400 font-medium">0 XLM</span>
            </div>
            <div className="pt-2.5 border-t border-white/[0.05] flex justify-between text-[#8d96a6] text-[11px]">
              <span className="font-sans">Protocol 30 Ledger</span>
              <span>
                #{ledger?.sequence ?? '—'} (v{ledger?.protocolVersion ?? 30})
              </span>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
