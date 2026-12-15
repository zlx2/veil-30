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
      <div className="h-24 rounded-xl border border-slate-800/70 bg-slate-950/60 flex items-center justify-center text-xs font-mono text-slate-500">
        Syncing live RedStone XLM/USD collar…
      </div>
    );
  }

  const spanMin = (collar.fairPrice * 9200n) / 10000n;
  const spanMax = (collar.fairPrice * 10800n) / 10000n;
  const pct = (val: bigint) => {
    const clamped = val < spanMin ? spanMin : val > spanMax ? spanMax : val;
    return Number(((clamped - spanMin) * 10000n) / (spanMax - spanMin)) / 100;
  };

  const liveMinPct = pct(collar.minPrice);
  const liveMaxPct = pct(collar.maxPrice);
  const proofMinPct = pct(proofMinPrice);
  const proofMaxPct = pct(proofMaxPrice);
  const buyerPct = pct(buyerLimitPrice);
  const sellerPct = pct(sellerLimitPrice);
  const execPct = pct(execPrice);

  const crosses = buyerLimitPrice >= sellerLimitPrice;
  const validMatch = crosses && execPrice >= proofMinPrice && execPrice <= proofMaxPrice;

  return (
    <div className="rounded-xl border border-slate-800/80 bg-[#0b0f16] p-4">
      <div className="flex items-center justify-between gap-2 mb-5">
        <div className="flex items-center gap-3 text-xs">
          <span className="font-semibold text-slate-200">RedStone ±5% Collar</span>
          <span className="font-mono text-slate-400">
            [{formatFixed7(collar.minPrice, 3)} – {formatFixed7(collar.maxPrice, 3)}]
          </span>
        </div>
        {validMatch ? (
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-emerald-400">
            <CheckCircle2 className="h-3.5 w-3.5" />
            Midpoint {formatFixed7(execPrice, 4)} XLM
          </span>
        ) : (
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-rose-400">
            <AlertTriangle className="h-3.5 w-3.5" />
            {crosses ? 'Outside Collar' : 'No Cross'}
          </span>
        )}
      </div>

      {/* Visual Price Band */}
      <div className="relative h-10 flex items-center select-none">
        <div className="absolute inset-x-0 h-2.5 rounded-full bg-slate-900 border border-slate-800" />
        <div
          className="absolute h-2.5 rounded-full bg-amber-500/20 border border-amber-500/40"
          style={{ left: `${liveMinPct}%`, width: `${Math.max(1, liveMaxPct - liveMinPct)}%` }}
        />
        <div
          className="absolute h-2.5 rounded-full bg-emerald-500/25 border border-emerald-400/50"
          style={{ left: `${proofMinPct}%`, width: `${Math.max(1, proofMaxPct - proofMinPct)}%` }}
        />

        {/* Seller Ask */}
        <div
          className="absolute -translate-x-1/2 flex flex-col items-center"
          style={{ left: `${sellerPct}%` }}
        >
          <span className="text-[10px] font-mono text-sky-400 -mt-6">ASK</span>
          <div className="h-4 w-0.5 bg-sky-400 rounded-full" />
        </div>

        {/* Buyer Bid */}
        <div
          className="absolute -translate-x-1/2 flex flex-col items-center"
          style={{ left: `${buyerPct}%` }}
        >
          <span className="text-[10px] font-mono text-indigo-400 -mt-6">BID</span>
          <div className="h-4 w-0.5 bg-indigo-400 rounded-full" />
        </div>

        {/* Midpoint Exec Dot */}
        <div
          className="absolute -translate-x-1/2 z-10"
          style={{ left: `${execPct}%` }}
        >
          <div
            className={`h-3.5 w-3.5 rounded-full border-2 ${
              validMatch
                ? 'bg-emerald-400 border-emerald-950 shadow-sm shadow-emerald-400/50'
                : 'bg-rose-500 border-rose-950'
            }`}
          />
        </div>
      </div>
    </div>
  );
};
