import React from 'react';
import { Check, AlertTriangle } from 'lucide-react';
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
      <div className="veil-surface rounded-xl h-28 flex items-center justify-center gap-2 text-xs text-zinc-500">
        <span className="h-1.5 w-1.5 rounded-full bg-zinc-500 animate-pulse" />
        Syncing live RedStone XLM/USD oracle…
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
    <div className="veil-surface rounded-xl p-5">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-7">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
          <span className="text-[13px] font-medium text-zinc-100 tracking-tight">
            RedStone ±5% Oracle Collar
          </span>
          <div className="hidden sm:flex items-center gap-4 text-[11px] text-zinc-500">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1.5 w-3 rounded-full bg-white/15" />
              ±5% Live Band
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1.5 w-3 rounded-full bg-emerald-400/40" />
              ±3.5% ZK Sub-Collar
            </span>
          </div>
        </div>

        {validMatch ? (
          <span className="inline-flex items-center gap-1.5 text-xs font-mono text-zinc-200 tabular-nums">
            <Check className="h-3.5 w-3.5 text-emerald-400" />
            <span>Midpoint {formatFixed7(execPrice, 4)} XLM</span>
          </span>
        ) : (
          <span className="inline-flex items-center gap-1.5 text-xs font-mono text-rose-400">
            <AlertTriangle className="h-3.5 w-3.5" />
            <span>{crosses ? 'Outside Collar' : 'No Cross'}</span>
          </span>
        )}
      </div>

      {/* Monochrome Precision Track */}
      <div className="relative h-9 flex items-center select-none mx-1">
        <div className="absolute inset-x-0 h-1.5 rounded-full bg-white/[0.06]" />

        {/* Outer ±5% Live Band */}
        <div
          className="absolute h-1.5 rounded-full bg-white/[0.14]"
          style={{ left: `${liveMinPct}%`, width: `${Math.max(1, liveMaxPct - liveMinPct)}%` }}
        />

        {/* Inner ±3.5% ZK Sub-Collar */}
        <div
          className="absolute h-1.5 rounded-full bg-emerald-400/30"
          style={{ left: `${proofMinPct}%`, width: `${Math.max(1, proofMaxPct - proofMinPct)}%` }}
        />

        {/* Crossed Spread Segment */}
        {crosses && (
          <div
            className="absolute h-1.5 rounded-full bg-emerald-400/60"
            style={{
              left: `${Math.min(sellerPct, buyerPct)}%`,
              width: `${Math.max(0.8, Math.abs(buyerPct - sellerPct))}%`,
            }}
          />
        )}

        {/* Fair Price Center Tick */}
        <div
          className="absolute -translate-x-1/2 h-4 w-px bg-white/25"
          style={{ left: `${fairPct}%` }}
        />

        {/* Seller Ask Marker */}
        <div
          className="absolute -translate-x-1/2 flex flex-col items-center transition-all duration-100"
          style={{ left: `${sellerPct}%` }}
        >
          <span className="text-[11px] font-medium text-zinc-400 -mt-7 tracking-wide">ASK</span>
          <div className="h-3.5 w-[1.5px] bg-zinc-400 rounded-full mt-1" />
        </div>

        {/* Buyer Bid Marker */}
        <div
          className="absolute -translate-x-1/2 flex flex-col items-center transition-all duration-100"
          style={{ left: `${buyerPct}%` }}
        >
          <span className="text-[11px] font-medium text-zinc-200 -mt-7 tracking-wide">BID</span>
          <div className="h-3.5 w-[1.5px] bg-zinc-200 rounded-full mt-1" />
        </div>

        {/* Midpoint Indicator */}
        <div
          className="absolute -translate-x-1/2 z-10 transition-all duration-100"
          style={{ left: `${execPct}%` }}
        >
          <div
            className={`h-3 w-3 rounded-full border-2 ${
              validMatch
                ? 'bg-emerald-400 border-[#09090b] shadow-[0_0_0_2px_rgba(52,211,153,0.28)]'
                : 'bg-rose-400 border-[#09090b]'
            }`}
          />
        </div>
      </div>

      {/* Calibrated Bottom Numeric Scale */}
      <div className="relative h-5 mt-1.5 mx-1 font-mono text-[11px] text-zinc-500 tabular-nums select-none">
        <span className="absolute -translate-x-1/2" style={{ left: `${liveMinPct}%` }}>
          {formatFixed7(collar.minPrice, 3)}
        </span>
        <span className="hidden sm:inline absolute -translate-x-1/2 text-zinc-500/80" style={{ left: `${proofMinPct}%` }}>
          {formatFixed7(proofMinPrice, 3)}
        </span>
        <span className="absolute -translate-x-1/2 text-zinc-300" style={{ left: `${fairPct}%` }}>
          Fair {formatFixed7(collar.fairPrice, 3)}
        </span>
        <span className="hidden sm:inline absolute -translate-x-1/2 text-zinc-500/80" style={{ left: `${proofMaxPct}%` }}>
          {formatFixed7(proofMaxPrice, 3)}
        </span>
        <span className="absolute -translate-x-1/2" style={{ left: `${liveMaxPct}%` }}>
          {formatFixed7(collar.maxPrice, 3)}
        </span>
      </div>
    </div>
  );
};
