import React from 'react';
import { CheckCircle2, AlertTriangle } from 'lucide-react';
import type { LiveOracleCollar } from '../lib/stellar';
import { formatFixed7 } from '../lib/crypto';

interface CollarGaugeProps {
  collar: LiveOracleCollar | null;
  buyerLimitPrice: bigint;
  sellerLimitPrice: bigint;
  execPrice: bigint;
  proofMinPrice: bigint;
  proofMaxPrice: bigint;
}

export const CollarGauge: React.FC<CollarGaugeProps> = ({
  collar,
  buyerLimitPrice,
  sellerLimitPrice,
  execPrice,
  proofMinPrice,
  proofMaxPrice,
}) => {
  if (!collar) {
    return (
      <div className="veil-card rounded-2xl h-32 flex items-center justify-center gap-2.5 text-xs font-mono text-slate-500">
        <span className="h-2 w-2 rounded-full bg-emerald-400/70 animate-pulse" />
        Syncing live RedStone XLM/USD collar…
      </div>
    );
  }

  const spanMin = (collar.fairPrice * 9250n) / 10000n;
  const spanMax = (collar.fairPrice * 10750n) / 10000n;
  const pct = (val: bigint) => {
    const clamped = val < spanMin ? spanMin : val > spanMax ? spanMax : val;
    return Number(((clamped - spanMin) * 10000n) / (spanMax - spanMin)) / 100;
  };

  const liveMinPct = pct(collar.minPrice);
  const liveMaxPct = pct(collar.maxPrice);
  const proofMinPct = pct(proofMinPrice);
  const proofMaxPct = pct(proofMaxPrice);
  const fairPct = pct(collar.fairPrice);
  const buyerPct = pct(buyerLimitPrice);
  const sellerPct = pct(sellerLimitPrice);
  const execPct = pct(execPrice);

  const crosses = buyerLimitPrice >= sellerLimitPrice;
  const validMatch = crosses && execPrice >= proofMinPrice && execPrice <= proofMaxPrice;

  return (
    <div className="veil-card rounded-2xl p-5">
      {/* Top Row: Title + Micro Legend + Live Execution Status */}
      <div className="flex flex-wrap items-center justify-between gap-3 mb-7">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
          <span className="font-semibold text-slate-100 tracking-tight">
            RedStone ±5% Oracle Collar
          </span>
          <div className="hidden sm:flex items-center gap-3 font-mono text-[11px] text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-xs bg-amber-400/45 border border-amber-400/70" />
              ±5% Live
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-xs bg-emerald-400/45 border border-emerald-400/75" />
              ±3.5% ZK Proof
            </span>
          </div>
        </div>

        {validMatch ? (
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 font-mono text-[11px] font-medium text-emerald-300 tabular-nums">
            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
            Midpoint {formatFixed7(execPrice, 4)} XLM
          </span>
        ) : (
          <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/35 bg-rose-500/10 px-3 py-1 font-mono text-[11px] font-medium text-rose-300">
            <AlertTriangle className="h-3.5 w-3.5" />
            {crosses ? 'Outside Collar' : 'No Cross'}
          </span>
        )}
      </div>

      {/* Calibrated Price Band Track */}
      <div className="relative h-10 flex items-center select-none mx-1">
        {/* Base Recessed Rail */}
        <div className="absolute inset-x-0 h-2.5 rounded-full bg-[#070a10] border border-slate-800/90 shadow-inner" />

        {/* Outer Live RedStone ±5% Band */}
        <div
          className="absolute h-2.5 rounded-full bg-amber-500/18 border border-amber-400/40"
          style={{ left: `${liveMinPct}%`, width: `${Math.max(1, liveMaxPct - liveMinPct)}%` }}
        />

        {/* Inner ZK Proof ±3.5% Sub-Collar */}
        <div
          className="absolute h-2.5 rounded-full bg-emerald-500/22 border border-emerald-400/45"
          style={{ left: `${proofMinPct}%`, width: `${Math.max(1, proofMaxPct - proofMinPct)}%` }}
        />

        {/* Crossed Dark Spread Highlight between ASK and BID */}
        {crosses && (
          <div
            className="absolute h-2.5 rounded-full bg-gradient-to-r from-sky-400/35 via-emerald-400/45 to-indigo-400/35"
            style={{
              left: `${Math.min(sellerPct, buyerPct)}%`,
              width: `${Math.max(0.8, Math.abs(buyerPct - sellerPct))}%`,
            }}
          />
        )}

        {/* Fair Price Center Hairline */}
        <div
          className="absolute -translate-x-1/2 h-5 w-px bg-slate-500/60"
          style={{ left: `${fairPct}%` }}
        />

        {/* Seller Ask Pin */}
        <div
          className="absolute -translate-x-1/2 flex flex-col items-center transition-all duration-100"
          style={{ left: `${sellerPct}%` }}
        >
          <span className="text-[10px] font-mono font-semibold text-sky-300 -mt-7 px-1.5 py-0.5 rounded bg-sky-500/10 border border-sky-400/25">
            ASK
          </span>
          <div className="h-4 w-0.5 bg-sky-400 rounded-full mt-0.5 shadow-sm shadow-sky-400/60" />
        </div>

        {/* Buyer Bid Pin */}
        <div
          className="absolute -translate-x-1/2 flex flex-col items-center transition-all duration-100"
          style={{ left: `${buyerPct}%` }}
        >
          <span className="text-[10px] font-mono font-semibold text-indigo-300 -mt-7 px-1.5 py-0.5 rounded bg-indigo-500/10 border border-indigo-400/25">
            BID
          </span>
          <div className="h-4 w-0.5 bg-indigo-400 rounded-full mt-0.5 shadow-sm shadow-indigo-400/60" />
        </div>

        {/* Midpoint Execution Orb */}
        <div
          className="absolute -translate-x-1/2 z-10 transition-all duration-100"
          style={{ left: `${execPct}%` }}
        >
          <div
            className={`h-4 w-4 rounded-full border-2 ${
              validMatch
                ? 'bg-emerald-400 border-[#06130e] shadow-[0_0_0_4px_rgba(16,185,129,0.2),0_0_14px_rgba(52,211,153,0.7)]'
                : 'bg-rose-500 border-rose-950 shadow-[0_0_0_4px_rgba(244,63,94,0.2)]'
            }`}
          />
        </div>
      </div>

      {/* Bottom Calibrated Numeric Axis */}
      <div className="relative h-5 mt-1.5 mx-1 font-mono text-[10px] tabular-nums select-none">
        <span
          className="absolute -translate-x-1/2 text-amber-400/75"
          style={{ left: `${liveMinPct}%` }}
        >
          {formatFixed7(collar.minPrice, 3)}
        </span>
        <span
          className="hidden sm:inline absolute -translate-x-1/2 text-emerald-400/65"
          style={{ left: `${proofMinPct}%` }}
        >
          {formatFixed7(proofMinPrice, 3)}
        </span>
        <span
          className="absolute -translate-x-1/2 text-slate-300 font-medium"
          style={{ left: `${fairPct}%` }}
        >
          Fair {formatFixed7(collar.fairPrice, 3)}
        </span>
        <span
          className="hidden sm:inline absolute -translate-x-1/2 text-emerald-400/65"
          style={{ left: `${proofMaxPct}%` }}
        >
          {formatFixed7(proofMaxPrice, 3)}
        </span>
        <span
          className="absolute -translate-x-1/2 text-amber-400/75"
          style={{ left: `${liveMaxPct}%` }}
        >
          {formatFixed7(collar.maxPrice, 3)}
        </span>
      </div>
    </div>
  );
};
