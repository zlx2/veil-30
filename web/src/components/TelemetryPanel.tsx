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
      label: 'settle_rfq · BN254 Groth16 + 16x Poseidon + RedStone',
      cpu: stats.settleCpu,
      accent: 'bg-zinc-100',
    },
    {
      label: 'withdraw_margin · ML-DSA-65 + Poseidon Path + SAC',
      cpu: stats.withdrawCpu,
      accent: 'bg-zinc-300',
    },
    {
      label: 'deposit_margin · CAP-84 W… SAC + Poseidon Tree',
      cpu: stats.depositCpu,
      accent: 'bg-zinc-400',
    },
    {
      label: 'commit_quote · ML-DSA-65 (3,309B) + Quote Tree',
      cpu: stats.commitQuoteCpu,
      accent: 'bg-zinc-500',
    },
  ];

  const handleCopyVerify = () => {
    void navigator.clipboard?.writeText('npm run verify -- scripts/reference-receipt.json');
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 veil-enter">
      {/* CPU Budget Bars */}
      <div className="lg:col-span-2 veil-surface rounded-xl p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-5">
          <div className="flex items-center gap-2">
            <Cpu className="h-4 w-4 text-zinc-400" />
            <h3 className="text-[14px] font-medium text-zinc-100 tracking-tight">
              Soroban Protocol 30 CPU Budget
            </h3>
          </div>
          <div className="flex items-center gap-2 font-mono text-xs tabular-nums">
            <span className="rounded-md border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 text-zinc-300">
              Prove {stats.proveMs !== null ? `${stats.proveMs}ms` : '—'}
            </span>
            <span className="rounded-md border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 text-zinc-300">
              ML-DSA-65 {stats.mlDsaSignMs !== null ? `${stats.mlDsaSignMs}ms` : '~16ms'}
            </span>
          </div>
        </div>

        <div className="space-y-4">
          {bars.map((bar) => {
            const pct = bar.cpu ? Math.min(100, (bar.cpu / CPU_LIMIT) * 100) : 0;
            return (
              <div key={bar.label}>
                <div className="flex justify-between gap-2 text-xs mb-1.5">
                  <span className="text-zinc-300 truncate">{bar.label}</span>
                  <span className="font-mono text-zinc-200 tabular-nums shrink-0">
                    {bar.cpu ? `${(bar.cpu / 1e6).toFixed(2)}M (${pct.toFixed(1)}%)` : '—'}
                  </span>
                </div>
                <div className="relative h-1.5 rounded-full bg-white/[0.07] overflow-hidden">
                  <div className="absolute inset-y-0 left-1/4 w-px bg-black/50" />
                  <div className="absolute inset-y-0 left-1/2 w-px bg-black/50" />
                  <div className="absolute inset-y-0 left-3/4 w-px bg-black/50" />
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
            className="inline-flex items-center gap-2 rounded-lg border border-white/[0.08] bg-[#0a0a0c] px-3 py-2 font-mono text-xs text-zinc-300 hover:border-white/20 hover:text-white transition max-w-full"
          >
            {copied ? (
              <Check className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
            ) : (
              <Copy className="h-3.5 w-3.5 text-zinc-500 shrink-0" />
            )}
            <span className="truncate">npm run verify -- scripts/reference-receipt.json</span>
          </button>

          <button
            onClick={onDownloadReceipt}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-white/[0.04] px-3.5 py-2 text-xs font-medium text-zinc-100 hover:bg-white/[0.08] transition shrink-0"
          >
            <Download className="h-3.5 w-3.5" />
            Export Receipt JSON
          </button>
        </div>
      </div>

      {/* CAP-84 W... Reserve Savings */}
      <div className="veil-surface rounded-xl p-5 sm:p-6 flex flex-col justify-between">
        <div>
          <div className="flex items-center gap-2 mb-5">
            <Layers className="h-4 w-4 text-zinc-400" />
            <h3 className="text-[14px] font-medium text-zinc-100 tracking-tight">
              CAP-84 W… Reserve Savings
            </h3>
          </div>

          <div className="flex justify-between items-baseline text-xs mb-3">
            <span className="text-zinc-400">Institutional Desks</span>
            <span className="font-mono text-base font-medium text-zinc-100 tabular-nums">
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
          <div className="mt-2 flex justify-between font-mono text-[11px] text-zinc-600">
            <span>2</span>
            <span>500</span>
            <span>1,000 desks</span>
          </div>
        </div>

        <div className="mt-6 space-y-2.5 veil-well rounded-lg p-4 font-mono text-xs tabular-nums">
          <div className="flex justify-between">
            <span className="text-zinc-500 font-sans">Legacy Accounts</span>
            <span className="text-zinc-500 line-through">{legacyReserveXlm.toLocaleString()} XLM</span>
          </div>
          <div className="flex justify-between">
            <span className="text-zinc-400 font-sans">VEIL-30 CAP-84</span>
            <span className="text-emerald-400 font-medium">0 XLM</span>
          </div>
          <div className="pt-2.5 border-t border-white/[0.06] flex justify-between text-zinc-500 text-[11px]">
            <span className="font-sans">CAP-88 Ledger</span>
            <span>#{ledger?.sequence ?? '—'} (v{ledger?.protocolVersion ?? 30})</span>
          </div>
        </div>
      </div>
    </div>
  );
};
