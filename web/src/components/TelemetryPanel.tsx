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
      color: 'from-emerald-500 to-teal-300',
      glow: 'shadow-[0_0_12px_rgba(52,211,153,0.35)]',
    },
    {
      label: 'withdraw_margin · ML-DSA-65 + Poseidon Path + SAC',
      cpu: stats.withdrawCpu,
      color: 'from-sky-500 to-cyan-300',
      glow: 'shadow-[0_0_10px_rgba(56,189,248,0.3)]',
    },
    {
      label: 'deposit_margin · CAP-84 W… SAC + Poseidon Tree',
      cpu: stats.depositCpu,
      color: 'from-indigo-500 to-violet-400',
      glow: 'shadow-[0_0_10px_rgba(129,140,248,0.3)]',
    },
    {
      label: 'commit_quote · ML-DSA-65 (3,309B) + Quote Tree',
      cpu: stats.commitQuoteCpu,
      color: 'from-amber-500 to-yellow-300',
      glow: 'shadow-[0_0_10px_rgba(251,191,36,0.3)]',
    },
  ];

  const handleCopyVerify = () => {
    void navigator.clipboard?.writeText('npm run verify -- scripts/reference-receipt.json');
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 veil-enter">
      {/* CPU Budget Bars */}
      <div className="lg:col-span-2 veil-card rounded-2xl p-6">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-5">
          <div className="flex items-center gap-2.5">
            <div className="h-7 w-7 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center">
              <Cpu className="h-3.5 w-3.5 text-emerald-400" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-100 tracking-tight">
                Soroban Protocol 30 CPU Budget
              </h3>
            </div>
          </div>
          <div className="flex items-center gap-2 font-mono text-xs tabular-nums">
            <span className="rounded-lg bg-[#06090e] border border-slate-800 px-2.5 py-1 text-emerald-300">
              Prove: {stats.proveMs !== null ? `${stats.proveMs}ms` : '—'}
            </span>
            <span className="rounded-lg bg-[#06090e] border border-slate-800 px-2.5 py-1 text-amber-300">
              ML-DSA-65: {stats.mlDsaSignMs !== null ? `${stats.mlDsaSignMs}ms` : '~16ms'}
            </span>
          </div>
        </div>

        <div className="space-y-4">
          {bars.map((bar) => {
            const pct = bar.cpu ? Math.min(100, (bar.cpu / CPU_LIMIT) * 100) : 0;
            return (
              <div key={bar.label}>
                <div className="flex justify-between gap-2 text-xs mb-1.5">
                  <span className="text-slate-300 truncate">{bar.label}</span>
                  <span className="font-mono text-slate-200 tabular-nums shrink-0">
                    {bar.cpu ? `${(bar.cpu / 1e6).toFixed(2)}M (${pct.toFixed(1)}%)` : '—'}
                  </span>
                </div>
                <div className="relative h-2 rounded-full bg-[#06090e] border border-slate-800/80 overflow-hidden">
                  {/* Subtle 25/50/75% budget guide ticks */}
                  <div className="absolute inset-y-0 left-1/4 w-px bg-slate-800/70" />
                  <div className="absolute inset-y-0 left-1/2 w-px bg-slate-800/70" />
                  <div className="absolute inset-y-0 left-3/4 w-px bg-slate-800/70" />
                  <div
                    className={`h-full rounded-full bg-gradient-to-r transition-all duration-500 ${bar.color} ${bar.glow}`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>

        <div className="mt-6 pt-4 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
          <button
            onClick={handleCopyVerify}
            className="inline-flex items-center gap-2 rounded-xl border border-slate-800 bg-[#06090e] px-3.5 py-2 font-mono text-xs text-slate-300 hover:border-slate-600 hover:text-white transition max-w-full"
          >
            {copied ? (
              <Check className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
            ) : (
              <Copy className="h-3.5 w-3.5 text-slate-500 shrink-0" />
            )}
            <span className="truncate">npm run verify -- scripts/reference-receipt.json</span>
          </button>

          <button
            onClick={onDownloadReceipt}
            className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-500/15 border border-emerald-500/40 px-4 py-2 font-mono text-xs font-medium text-emerald-200 hover:bg-emerald-500/25 transition shrink-0"
          >
            <Download className="h-3.5 w-3.5" />
            Export Receipt JSON
          </button>
        </div>
      </div>

      {/* CAP-84 W... Reserve Savings */}
      <div className="veil-card rounded-2xl p-6 flex flex-col justify-between">
        <div>
          <div className="flex items-center gap-2.5 mb-5">
            <div className="h-7 w-7 rounded-lg bg-indigo-500/15 border border-indigo-500/30 flex items-center justify-center">
              <Layers className="h-3.5 w-3.5 text-indigo-400" />
            </div>
            <h3 className="text-sm font-semibold text-slate-100 tracking-tight">
              CAP-84 W… Reserve Savings
            </h3>
          </div>

          <div className="flex justify-between items-baseline text-xs mb-3">
            <span className="text-slate-400">Institutional Desks</span>
            <span className="font-mono text-base font-bold text-indigo-300 tabular-nums">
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
            style={
              {
                '--slider-color': '#818cf8',
                '--slider-glow': 'rgba(129, 140, 248, 0.5)',
                '--slider-pct': `${deskSliderPct}%`,
              } as React.CSSProperties
            }
            className="veil-slider"
          />
          <div className="mt-1.5 flex justify-between font-mono text-[10px] text-slate-600">
            <span>2</span>
            <span>500</span>
            <span>1,000 desks</span>
          </div>
        </div>

        <div className="mt-6 space-y-2.5 rounded-xl border border-slate-800/80 bg-[#06090e] p-4 font-mono text-xs tabular-nums">
          <div className="flex justify-between">
            <span className="text-slate-500">Legacy Accounts</span>
            <span className="text-slate-400 line-through">{legacyReserveXlm.toLocaleString()} XLM</span>
          </div>
          <div className="flex justify-between">
            <span className="text-slate-500">VEIL-30 CAP-84</span>
            <span className="text-emerald-400 font-bold">0 XLM</span>
          </div>
          <div className="pt-2.5 border-t border-slate-800/80 flex justify-between text-slate-400 text-[11px]">
            <span>CAP-88 Ledger</span>
            <span>#{ledger?.sequence ?? '—'} (v{ledger?.protocolVersion ?? 30})</span>
          </div>
        </div>
      </div>
    </div>
  );
};
