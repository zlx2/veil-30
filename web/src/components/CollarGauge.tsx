import React from 'react';
import { Check, AlertTriangle } from 'lucide-react';
import type { LiveOracleCollar } from '../lib/stellar';
import { formatAgeCompact, formatFixed7 } from '../lib/crypto';

interface CollarGaugeProps {
  collar: LiveOracleCollar | null;
  ledgerCloseSec?: number;
  buyerLimitPrice: bigint;
  sellerLimitPrice: bigint;
  execPrice: bigint;
  proofMinPrice: bigint;
  proofMaxPrice: bigint;
}

/**
 * Compact embedded RedStone ±5% oracle collar band rendered inside the
 * Protocol 30 Veil column — shows live ±5% ceiling/floor, ±3.5% ZK sub-collar,
 * sealed ASK/BID spread, live oracle age, and verified clearing midpoint.
 */
export const CollarGauge: React.FC<CollarGaugeProps> = ({
  collar,
  ledgerCloseSec,
  buyerLimitPrice,
  sellerLimitPrice,
  execPrice,
  proofMinPrice,
  proofMaxPrice,
}) => {
  if (!collar) {
    return (
      <div className="py-5 flex items-center justify-center gap-2 text-xs text-[#98a1b0]">
        <span className="h-1.5 w-1.5 rounded-full bg-emerald-400/80 animate-pulse" />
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

  const effectiveOracleSec = Math.floor(
    Number(
      collar.oraclePackageTsMs < collar.oracleWriteTsMs
        ? collar.oraclePackageTsMs
        : collar.oracleWriteTsMs
    ) / 1000
  );
  const refNowSec = ledgerCloseSec || Math.floor(Date.now() / 1000);
  const oracleAgeSec = Math.max(0, refNowSec - effectiveOracleSec);

  return (
    <div>
      <div className="flex items-center justify-between gap-2 mb-5">
        <span className="text-[11px] font-mono uppercase tracking-[0.08em] text-[#7c8594]">
          RedStone ±5% · {formatAgeCompact(oracleAgeSec)}
        </span>

        {validMatch ? (
          <span className="inline-flex items-center gap-1 font-mono text-[11px] text-emerald-400 tabular-nums">
            <Check className="h-3 w-3" />
            <span>Inside Collar</span>
          </span>
        ) : (
          <span className="inline-flex items-center gap-1 font-mono text-[11px] text-rose-400">
            <AlertTriangle className="h-3 w-3" />
            <span>{crosses ? 'Collar Breach' : 'No Cross'}</span>
          </span>
        )}
      </div>

      {/* Sleek Precision Track */}
      <div className="relative h-7 flex items-center select-none mx-0.5">
        <div className="absolute inset-x-0 h-[5px] rounded-full bg-white/[0.07]" />

        {/* Outer ±5% Live Band */}
        <div
          className="absolute h-[5px] rounded-full bg-white/[0.15]"
          style={{ left: `${liveMinPct}%`, width: `${Math.max(1, liveMaxPct - liveMinPct)}%` }}
        />

        {/* Inner ±3.5% ZK Sub-Collar */}
        <div
          className="absolute h-[5px] rounded-full bg-emerald-400/30"
          style={{ left: `${proofMinPct}%`, width: `${Math.max(1, proofMaxPct - proofMinPct)}%` }}
        />

        {/* Crossed Spread Segment */}
        {crosses && (
          <div
            className="absolute h-[5px] rounded-full bg-emerald-400/65"
            style={{
              left: `${Math.min(sellerPct, buyerPct)}%`,
              width: `${Math.max(0.8, Math.abs(buyerPct - sellerPct))}%`,
            }}
          />
        )}

        {/* Fair Center Tick */}
        <div
          className="absolute -translate-x-1/2 h-3 w-px bg-white/30"
          style={{ left: `${fairPct}%` }}
        />

        {/* Ask Tick */}
        <div
          className="absolute -translate-x-1/2 flex flex-col items-center transition-all duration-100"
          style={{ left: `${sellerPct}%` }}
        >
          <span className="font-mono text-[10px] text-[#98a1b0] -mt-6">ASK</span>
          <div className="h-2.5 w-px bg-[#98a1b0] mt-0.5" />
        </div>

        {/* Bid Tick */}
        <div
          className="absolute -translate-x-1/2 flex flex-col items-center transition-all duration-100"
          style={{ left: `${buyerPct}%` }}
        >
          <span className="font-mono text-[10px] text-[#dce1ea] -mt-6">BID</span>
          <div className="h-2.5 w-px bg-[#dce1ea] mt-0.5" />
        </div>

        {/* Midpoint Dot */}
        <div
          className="absolute -translate-x-1/2 z-10 transition-all duration-100"
          style={{ left: `${execPct}%` }}
        >
          <div
            className={`h-2.5 w-2.5 rounded-full border-2 ${
              validMatch
                ? 'bg-emerald-400 border-[#0c0f14] shadow-[0_0_0_2px_rgba(52,211,153,0.28)]'
                : 'bg-rose-400 border-[#0c0f14]'
            }`}
          />
        </div>
      </div>

      {/* Compact Numeric Floor / Fair / Ceiling */}
      <div className="mt-1.5 flex items-center justify-between font-mono text-[11px] tabular-nums select-none">
        <span className="text-[#7c8594]">{formatFixed7(collar.minPrice, 3)}</span>
        <span className="text-[#cbd2de]">Fair {formatFixed7(collar.fairPrice, 3)} XLM</span>
        <span className="text-[#7c8594]">{formatFixed7(collar.maxPrice, 3)}</span>
      </div>
    </div>
  );
};
