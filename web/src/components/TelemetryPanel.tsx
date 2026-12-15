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

  const bars = [
    { label: 'settle_rfq · BN254 Groth16 + 16x Poseidon + RedStone', cpu: stats.settleCpu, color: 'bg-emerald-400' },
    { label: 'withdraw_margin · ML-DSA-65 + Poseidon Path + SAC', cpu: stats.withdrawCpu, color: 'bg-sky-400' },
    { label: 'deposit_margin · CAP-84 W… SAC + Poseidon Tree', cpu: stats.depositCpu, color: 'bg-indigo-400' },
    { label: 'commit_quote · ML-DSA-65 (3,309B) + Quote Tree', cpu: stats.commitQuoteCpu, color: 'bg-amber-400' },
  ];

  const handleCopyVerify = () => {
    void navigator.clipboard?.writeText('npm run verify -- scripts/reference-receipt.json');
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
      {/* CPU Budget Bars */}
      <div className="lg:col-span-2 rounded-2xl border border-slate-800/90 bg-[#0b0f16] p-6">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-5">
          <div className="flex items-center gap-2">
            <Cpu className="h-4 w-4 text-emerald-400" />
            <h3 className="text-sm font-semibold text-slate-100">Soroban Protocol 30 CPU Budget</h3>
          </div>
          <div className="flex items-center gap-2 font-mono text-xs">
            <span className="rounded-lg bg-slate-900 border border-slate-800 px-2.5 py-1 text-emerald-300">
              Prove: {stats.proveMs !== null ? `${stats.proveMs}ms` : '—'}
            </span>
            <span className="rounded-lg bg-slate-900 border border-slate-800 px-2.5 py-1 text-amber-300">
              ML-DSA-65: {stats.mlDsaSignMs !== null ? `${stats.mlDsaSignMs}ms` : '~16ms'}
            </span>
          </div>
        </div>

        <div className="space-y-4">
          {bars.map((bar) => {
            const pct = bar.cpu ? Math.min(100, (bar.cpu / CPU_LIMIT) * 100) : 0;
            return (
              <div key={bar.label}>
                <div className="flex justify-between text-xs mb-1.5">
                  <span className="text-slate-300">{bar.label}</span>
                  <span className="font-mono text-slate-200">
                    {bar.cpu ? `${(bar.cpu / 1e6).toFixed(2)}M (${pct.toFixed(1)}%)` : '—'}
                  </span>
                </div>
                <div className="h-2 rounded-full bg-slate-900 overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-500 ${bar.color}`}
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
            className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-300 hover:border-slate-600 transition"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5 text-slate-500" />}
            npm run verify -- scripts/reference-receipt.json
          </button>

          <button
            onClick={onDownloadReceipt}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 px-3.5 py-1.5 font-mono text-xs font-medium text-emerald-200 hover:bg-emerald-500/25 transition"
          >
            <Download className="h-3.5 w-3.5" />
            Export Receipt JSON
          </button>
        </div>
      </div>

      {/* CAP-84 W... Reserve Savings */}
      <div className="rounded-2xl border border-slate-800/90 bg-[#0b0f16] p-6 flex flex-col justify-between">
        <div>
          <div className="flex items-center gap-2 mb-4">
            <Layers className="h-4 w-4 text-indigo-400" />
            <h3 className="text-sm font-semibold text-slate-100">CAP-84 W… Reserve Savings</h3>
          </div>

          <div className="flex justify-between text-xs mb-2">
            <span className="text-slate-400">Institutional Desks</span>
            <span className="font-mono font-bold text-indigo-300">{deskCount}</span>
          </div>
          <input
            type="range"
            min={2}
            max={1000}
            step={2}
            value={deskCount}
            onChange={(e) => setDeskCount(Number(e.target.value))}
            className="w-full accent-indigo-400 cursor-pointer"
          />
        </div>

        <div className="mt-6 space-y-2.5 rounded-xl border border-slate-800/80 bg-slate-950/70 p-4 font-mono text-xs">
          <div className="flex justify-between">
            <span className="text-slate-500">Legacy Accounts</span>
            <span className="text-slate-400 line-through">{legacyReserveXlm.toFixed(0)} XLM</span>
          </div>
          <div className="flex justify-between">
            <span className="text-slate-500">VEIL-30 CAP-84</span>
            <span className="text-emerald-400 font-bold">0 XLM</span>
          </div>
          <div className="pt-2 border-t border-slate-800 flex justify-between text-slate-400 text-[11px]">
            <span>CAP-88 Ledger</span>
            <span>#{ledger?.sequence ?? '—'} (v{ledger?.protocolVersion ?? 30})</span>
          </div>
        </div>
      </div>
    </div>
  );
};
