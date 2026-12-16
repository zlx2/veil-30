import React, { useState } from 'react';
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Eye,
  KeyRound,
  Loader2,
  Lock,
  LogOut,
  RotateCcw,
  Shield,
} from 'lucide-react';
import type { LiveOracleCollar } from '../lib/stellar';
import { formatFixed7 } from '../lib/crypto';
import { CollarGauge } from './CollarGauge';

export interface PublicSettlementView {
  settled: boolean;
  txHash?: string;
  explorerUrl?: string;
  epochId: string;
  aspRoot: string;
  buyerNullifier?: string;
  sellerNullifier?: string;
  newBuyerNote?: string;
  newSellerNote?: string;
  newBalRoot: string;
  proofMinPrice: bigint;
  proofMaxPrice: bigint;
}

export interface PrivateDeskView {
  alphaDeskId: string;
  betaDeskId: string;
  alphaMuxedW: string;
  betaMuxedW: string;
  alphaPreQuote: bigint;
  alphaPreBase: bigint;
  alphaPostQuote: bigint;
  alphaPostBase: bigint;
  betaPreQuote: bigint;
  betaPreBase: bigint;
  betaPostQuote: bigint;
  betaPostBase: bigint;
  execPrice: bigint;
  fillSize: bigint;
  notional: bigint;
  settled: boolean;
  withdrawn: boolean;
  withdrawTxUrl?: string;
  deliveredTustb?: bigint;
  isLivePreview: boolean;
}

export interface PipelineGateItem {
  idx: 1 | 2 | 3 | 4;
  title: string;
  sub: string;
  done: boolean;
  running: boolean;
  active: boolean;
  metric: string | null;
  link?: string;
}

interface ClearingStageProps {
  stage: 'reference' | 'launching' | 'funded' | 'quoted' | 'settled' | 'withdrawn';
  busy: boolean;
  busyMessage: string;
  progressPct: number;
  elapsedSec: number;
  activeContractId: string;
  collar: LiveOracleCollar | null;
  ledgerCloseSec?: number;
  buyerBidBps: number;
  sellerAskBps: number;
  orderSizeTustb: number;
  onBuyerBidChange: (v: number) => void;
  onSellerAskChange: (v: number) => void;
  onOrderSizeChange: (v: number) => void;
  derivedPricing: {
    buyerLimitPrice: bigint;
    sellerLimitPrice: bigint;
    execPrice: bigint;
    proofMinPrice: bigint;
    proofMaxPrice: bigint;
    fillSize: bigint;
    notional: bigint;
    validMatch: boolean;
  };
  pipelineSteps: PipelineGateItem[];
  publicView: PublicSettlementView;
  privateView: PrivateDeskView;
  onManualStep2: () => void;
  onManualStep3: () => void;
  onManualStep4: () => void;
  onResetToReference: () => void;
  onOpenAttackLab: () => void;
}

function shortHex(decStr?: string): string {
  if (!decStr) return '—';
  try {
    const h = BigInt(decStr).toString(16).padStart(64, '0');
    return `0x${h.slice(0, 6)}…${h.slice(-6)}`;
  } catch {
    return decStr.slice(0, 14);
  }
}

function shortPair(a?: string, b?: string): string {
  if (!a || !b) return '—';
  try {
    const ha = BigInt(a).toString(16).padStart(64, '0');
    const hb = BigInt(b).toString(16).padStart(64, '0');
    return `0x${ha.slice(0, 4)}…${ha.slice(-4)} · 0x${hb.slice(0, 4)}…${hb.slice(-4)}`;
  } catch {
    return '—';
  }
}

export const ClearingStage: React.FC<ClearingStageProps> = ({
  stage,
  busy,
  busyMessage,
  progressPct,
  elapsedSec,
  activeContractId,
  collar,
  ledgerCloseSec,
  buyerBidBps,
  sellerAskBps,
  orderSizeTustb,
  onBuyerBidChange,
  onSellerAskChange,
  onOrderSizeChange,
  derivedPricing,
  pipelineSteps,
  publicView,
  privateView,
  onManualStep2,
  onManualStep3,
  onManualStep4,
  onResetToReference,
  onOpenAttackLab,
}) => {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyValue = (key: string, val?: string) => {
    if (!val) return;
    void navigator.clipboard?.writeText(val);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const slidersLocked = stage !== 'funded' && stage !== 'reference';
  const bidSliderPct = ((buyerBidBps - -250) / (300 - -250)) * 100;
  const askSliderPct = ((sellerAskBps - -300) / (250 - -300)) * 100;
  const lotSliderPct = ((orderSizeTustb - 1) / (8 - 1)) * 100;

  const isMidSession = stage === 'funded' || stage === 'quoted' || stage === 'settled';
  const showStatusRibbon = busy || stage !== 'reference';

  const redactedFields = [
    { label: 'Counterparties', width: 'w-28' },
    { label: 'Trade Direction', width: 'w-20' },
    { label: 'Bid / Ask / Exec Price', width: 'w-24' },
    { label: 'Treasury Lot Size', width: 'w-20' },
  ];

  const onChainRows = [
    {
      key: 'asp',
      label: 'ASP Allowlist Root',
      display: shortHex(publicView.aspRoot),
      raw: publicView.aspRoot,
    },
    {
      key: 'null',
      label: 'Spent Nullifiers',
      display: shortPair(publicView.buyerNullifier, publicView.sellerNullifier),
      raw: `${publicView.buyerNullifier ?? ''},${publicView.sellerNullifier ?? ''}`,
    },
    {
      key: 'notes',
      label: 'New Balance Notes',
      display: shortPair(publicView.newBuyerNote, publicView.newSellerNote),
      raw: `${publicView.newBuyerNote ?? ''},${publicView.newSellerNote ?? ''}`,
    },
    {
      key: 'bal',
      label: 'Updated Balance Root',
      display: shortHex(publicView.newBalRoot),
      raw: publicView.newBalRoot,
    },
  ];

  return (
    <div className="space-y-4 veil-enter">
      {/* CONTEXTUAL LIVE EXECUTION / STEP-BY-STEP RIBBON (HIDDEN WHEN IDLE TO AVOID CHROME CLUTTER) */}
      {showStatusRibbon && (
        <div className="relative rounded-xl border border-white/[0.075] bg-[#0e1117]/90 px-4 sm:px-5 py-3 flex flex-wrap items-center justify-between gap-3 overflow-hidden">
          <div className="flex items-center gap-2.5 min-w-0 text-xs">
            {busy ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-emerald-400 shrink-0" />
                <span className="text-[#dce1ea] truncate">{busyMessage}</span>
              </>
            ) : stage === 'funded' ? (
              <>
                <span className="h-2 w-2 rounded-full bg-emerald-400 shrink-0" />
                <span className="text-[#dce1ea]">
                  Desks funded via CAP-84 W… — adjust limits on the left, then sign quotes.
                </span>
              </>
            ) : stage === 'quoted' ? (
              <>
                <span className="h-2 w-2 rounded-full bg-emerald-400 shrink-0" />
                <span className="text-[#dce1ea]">
                  ML-DSA-65 quotes sealed in Quote Tree — ready for browser BN254 Groth16 proof.
                </span>
              </>
            ) : stage === 'settled' ? (
              <>
                <span className="h-2 w-2 rounded-full bg-emerald-400 shrink-0" />
                <span className="text-[#dce1ea]">
                  Atomic BN254 settlement verified — Desk Alpha can now exit shielded tUSTB.
                </span>
              </>
            ) : (
              <>
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
                <span className="text-[#dce1ea]">
                  Live isolated cycle complete ·{' '}
                  {formatFixed7(privateView.deliveredTustb ?? privateView.fillSize, 2)} tUSTB
                  delivered on-chain
                </span>
              </>
            )}
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {busy ? (
              <span className="font-mono text-xs text-[#9ca3b2] tabular-nums">
                {elapsedSec.toFixed(1)}s · {progressPct}%
              </span>
            ) : stage === 'funded' ? (
              <button
                onClick={onManualStep2}
                disabled={!derivedPricing.validMatch}
                className="veil-btn-primary inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium disabled:opacity-40"
              >
                <KeyRound className="h-3.5 w-3.5" />
                Step 2 · Sign Quotes
              </button>
            ) : stage === 'quoted' ? (
              <button
                onClick={onManualStep3}
                className="veil-btn-primary inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium"
              >
                <Cpu className="h-3.5 w-3.5" />
                Step 3 · Prove & Settle
              </button>
            ) : stage === 'settled' ? (
              <button
                onClick={onManualStep4}
                className="veil-btn-primary inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium"
              >
                <LogOut className="h-3.5 w-3.5" />
                Step 4 · PQ Exit
              </button>
            ) : (
              <button
                onClick={onOpenAttackLab}
                className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.1] bg-white/[0.04] px-2.5 py-1 text-xs font-medium text-[#dce1ea] hover:bg-white/[0.08] transition"
              >
                Test 4 Live Attacks
                <ArrowRight className="h-3 w-3" />
              </button>
            )}

            {isMidSession && !busy && (
              <button
                onClick={onResetToReference}
                className="inline-flex items-center gap-1 rounded-md border border-white/[0.08] px-2.5 py-1 text-xs text-[#98a1b0] hover:text-[#e4e7ec] hover:bg-white/[0.04] transition"
              >
                <RotateCcw className="h-3 w-3" />
                Reset
              </button>
            )}
          </div>

          {busy && (
            <div className="absolute inset-x-0 bottom-0 h-[2px] bg-white/[0.06]">
              <div
                className="h-full bg-emerald-400/85 transition-all duration-500"
                style={{ width: `${Math.max(4, progressPct)}%` }}
              />
            </div>
          )}
        </div>
      )}

      {/* CLEAN 3-COLUMN ARCHITECTURAL GRID — ALIGNED HEADERS, BODIES & FOOTERS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 items-stretch">
        {/* ================================================================ */}
        {/* STAGE 01: PRIVATE DESKS (OFF-CHAIN WITNESS & LIVE QUOTE LIMITS)  */}
        {/* ================================================================ */}
        <section className="veil-stage rounded-2xl overflow-hidden flex flex-col">
          <div className="h-12 px-5 border-b border-white/[0.05] flex items-center justify-between gap-2 shrink-0">
            <div className="flex items-center gap-2">
              <span className="font-mono text-[11px] text-[#6e7785]">01</span>
              <Lock className="h-3.5 w-3.5 text-[#8f99a8]" />
              <h2 className="text-[13px] font-medium text-[#e4e7ec] tracking-tight">
                Private Desks
              </h2>
            </div>
            <span className="font-mono text-[11px] text-[#7c8594]">
              {privateView.isLivePreview ? 'Live Preview' : 'On-Chain Settled'}
            </span>
          </div>

          <div className="flex-1 flex flex-col">
            {/* Desk Alpha · Buyer */}
            <div className="px-5 py-4 border-b border-white/[0.05] space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-[13px] font-medium text-[#e4e7ec]">Desk Alpha</span>
                  <span className="text-[11px] text-[#7c8594]">Buyer</span>
                </div>
                <span
                  className="font-mono text-[11px] text-[#7c8594]"
                  title={`CAP-84 Muxed Deposit Address: ${privateView.alphaMuxedW}`}
                >
                  {privateView.alphaMuxedW.slice(0, 7)}…{privateView.alphaMuxedW.slice(-5)}
                </span>
              </div>

              <div>
                <div className="flex items-baseline justify-between text-xs mb-2">
                  <span className="text-[#8d96a6]">Max Bid Limit</span>
                  <span className="font-mono text-[#dce1ea] tabular-nums">
                    {formatFixed7(derivedPricing.buyerLimitPrice, 3)} XLM{' '}
                    <span className="text-[#7c8594]">
                      ({buyerBidBps >= 0 ? `+${(buyerBidBps / 100).toFixed(2)}%` : `${(buyerBidBps / 100).toFixed(2)}%`})
                    </span>
                  </span>
                </div>
                <input
                  type="range"
                  min={-250}
                  max={300}
                  step={25}
                  value={buyerBidBps}
                  disabled={slidersLocked}
                  onChange={(e) => onBuyerBidChange(Number(e.target.value))}
                  style={{ '--slider-pct': `${bidSliderPct}%` } as React.CSSProperties}
                  className="veil-slider"
                />
              </div>

              <div className="grid grid-cols-2 gap-3 pt-1 font-mono text-xs tabular-nums">
                <div>
                  <div className="font-sans text-[11px] text-[#7c8594] mb-0.5">XLM Margin</div>
                  <div className="text-[#98a1b0]">
                    {formatFixed7(privateView.alphaPreQuote, 2)}{' '}
                    <span className="text-[#5e6675]">→</span>{' '}
                    <span className="text-[#dce1ea]">{formatFixed7(privateView.alphaPostQuote, 2)}</span>
                  </div>
                </div>
                <div>
                  <div className="font-sans text-[11px] text-[#7c8594] mb-0.5">tUSTB Treasury</div>
                  <div className="text-[#98a1b0]">
                    0.00 <span className="text-[#5e6675]">→</span>{' '}
                    <span className="text-[#dce1ea]">{formatFixed7(privateView.alphaPostBase, 2)}</span>
                    <span className="text-emerald-400/90 ml-1">
                      +{formatFixed7(privateView.fillSize, 2)}
                    </span>
                  </div>
                </div>
              </div>
            </div>

            {/* Desk Beta · Dealer */}
            <div className="px-5 py-4 border-b border-white/[0.05] space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-[13px] font-medium text-[#e4e7ec]">Desk Beta</span>
                  <span className="text-[11px] text-[#7c8594]">Dealer</span>
                </div>
                <span
                  className="font-mono text-[11px] text-[#7c8594]"
                  title={`CAP-84 Muxed Deposit Address: ${privateView.betaMuxedW}`}
                >
                  {privateView.betaMuxedW.slice(0, 7)}…{privateView.betaMuxedW.slice(-5)}
                </span>
              </div>

              <div>
                <div className="flex items-baseline justify-between text-xs mb-2">
                  <span className="text-[#8d96a6]">Min Ask Limit</span>
                  <span className="font-mono text-[#dce1ea] tabular-nums">
                    {formatFixed7(derivedPricing.sellerLimitPrice, 3)} XLM{' '}
                    <span className="text-[#7c8594]">
                      ({sellerAskBps >= 0 ? `+${(sellerAskBps / 100).toFixed(2)}%` : `${(sellerAskBps / 100).toFixed(2)}%`})
                    </span>
                  </span>
                </div>
                <input
                  type="range"
                  min={-300}
                  max={250}
                  step={25}
                  value={sellerAskBps}
                  disabled={slidersLocked}
                  onChange={(e) => onSellerAskChange(Number(e.target.value))}
                  style={{ '--slider-pct': `${askSliderPct}%` } as React.CSSProperties}
                  className="veil-slider"
                />
              </div>

              <div className="grid grid-cols-2 gap-3 pt-1 font-mono text-xs tabular-nums">
                <div>
                  <div className="font-sans text-[11px] text-[#7c8594] mb-0.5">XLM Proceeds</div>
                  <div className="text-[#98a1b0]">
                    0.00 <span className="text-[#5e6675]">→</span>{' '}
                    <span className="text-[#dce1ea]">{formatFixed7(privateView.betaPostQuote, 2)}</span>
                    <span className="text-emerald-400/90 ml-1">
                      +{formatFixed7(privateView.notional, 2)}
                    </span>
                  </div>
                </div>
                <div>
                  <div className="font-sans text-[11px] text-[#7c8594] mb-0.5">tUSTB Inventory</div>
                  <div className="text-[#98a1b0]">
                    {formatFixed7(privateView.betaPreBase, 2)}{' '}
                    <span className="text-[#5e6675]">→</span>{' '}
                    <span className="text-[#dce1ea]">{formatFixed7(privateView.betaPostBase, 2)}</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Order Lot Size Slider */}
            <div className="px-5 py-4 mt-auto">
              <div className="flex items-baseline justify-between text-xs mb-2">
                <span className="text-[#8d96a6]">Treasury Lot Size</span>
                <span className="font-mono text-[#dce1ea] tabular-nums">
                  {orderSizeTustb.toFixed(1)} tUSTB
                </span>
              </div>
              <input
                type="range"
                min={1}
                max={8}
                step={0.5}
                value={orderSizeTustb}
                disabled={slidersLocked}
                onChange={(e) => onOrderSizeChange(Number(e.target.value))}
                style={{ '--slider-pct': `${lotSliderPct}%` } as React.CSSProperties}
                className="veil-slider"
              />
            </div>
          </div>

          {/* Unified Footer Band */}
          <div className="h-[52px] px-5 border-t border-white/[0.05] bg-[#0c0f15]/75 grid grid-cols-3 items-center gap-2 tabular-nums shrink-0">
            <div>
              <div className="text-[10px] text-[#7c8594]">Fill</div>
              <div className="font-mono text-xs text-[#e4e7ec]">
                {formatFixed7(privateView.fillSize, 2)} tUSTB
              </div>
            </div>
            <div>
              <div className="text-[10px] text-[#7c8594]">Midpoint</div>
              <div
                className={`font-mono text-xs ${
                  derivedPricing.validMatch ? 'text-[#e4e7ec]' : 'text-rose-400'
                }`}
              >
                {derivedPricing.validMatch ? formatFixed7(privateView.execPrice, 4) : 'No Cross'}
              </div>
            </div>
            <div className="text-right">
              <div className="text-[10px] text-[#7c8594]">Notional</div>
              <div className="font-mono text-xs text-[#e4e7ec]">
                {formatFixed7(privateView.notional, 2)} XLM
              </div>
            </div>
          </div>
        </section>

        {/* ================================================================ */}
        {/* STAGE 02: PROTOCOL 30 SHIELD (ORACLE COLLAR + 4 ON-CHAIN GATES)  */}
        {/* ================================================================ */}
        <section className="veil-stage-core rounded-2xl overflow-hidden flex flex-col">
          <div className="h-12 px-5 border-b border-white/[0.05] flex items-center justify-between gap-2 shrink-0">
            <div className="flex items-center gap-2">
              <span className="font-mono text-[11px] text-[#6e7785]">02</span>
              <Shield className="h-3.5 w-3.5 text-emerald-400/85" />
              <h2 className="text-[13px] font-medium text-[#e4e7ec] tracking-tight">
                Protocol 30 Veil
              </h2>
            </div>
            <span className="font-mono text-[11px] text-[#7c8594]">4 On-Chain Gates</span>
          </div>

          {/* Embedded Sleek RedStone Collar Band */}
          <div className="px-5 py-4 border-b border-white/[0.05]">
            <CollarGauge
              collar={collar}
              ledgerCloseSec={ledgerCloseSec}
              buyerLimitPrice={derivedPricing.buyerLimitPrice}
              sellerLimitPrice={derivedPricing.sellerLimitPrice}
              execPrice={derivedPricing.execPrice}
              proofMinPrice={derivedPricing.proofMinPrice}
              proofMaxPrice={derivedPricing.proofMaxPrice}
            />
          </div>

          {/* 4 Vertical Protocol 30 Cryptographic Gates */}
          <div className="flex-1 grid grid-rows-4 divide-y divide-white/[0.05]">
            {pipelineSteps.map((step) => {
              const highlighted = step.running || step.active;
              return (
                <div
                  key={step.idx}
                  className={`px-5 py-3 flex items-center justify-between gap-3 transition-colors ${
                    step.running
                      ? 'bg-white/[0.035]'
                      : step.active
                        ? 'bg-white/[0.02]'
                        : ''
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <div
                      className={`h-5 w-5 rounded-full flex items-center justify-center font-mono text-[11px] shrink-0 ${
                        step.running
                          ? 'bg-emerald-400/15 text-emerald-400 border border-emerald-400/35'
                          : step.done && !highlighted
                            ? 'text-emerald-400/90'
                            : 'border border-white/[0.12] text-[#8d96a6]'
                      }`}
                    >
                      {step.running ? (
                        <Loader2 className="h-3 w-3 animate-spin" />
                      ) : step.done && !highlighted ? (
                        <CheckCircle2 className="h-4 w-4" />
                      ) : (
                        step.idx
                      )}
                    </div>
                    <div className="min-w-0">
                      <div className="text-[13px] font-medium text-[#e4e7ec] truncate">
                        {step.title}
                      </div>
                      <div className="text-[11px] text-[#838d9c] truncate">{step.sub}</div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums shrink-0">
                    <span
                      className={
                        step.running
                          ? 'text-emerald-400'
                          : step.done
                            ? 'text-[#98a1b0]'
                            : 'text-[#6e7785]'
                      }
                    >
                      {step.running
                        ? `${elapsedSec.toFixed(1)}s`
                        : step.done && step.metric
                          ? step.metric
                          : 'Queued'}
                    </span>
                    {step.done && !step.running && step.link && (
                      <a
                        href={step.link}
                        target="_blank"
                        rel="noreferrer"
                        title="Verify transaction on Stellar.Expert"
                        className="inline-flex items-center text-[#8d96a6] hover:text-[#e4e7ec] transition"
                      >
                        <ArrowUpRight className="h-3.5 w-3.5" />
                      </a>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Unified Footer Band */}
          <div className="h-[52px] px-5 border-t border-white/[0.05] bg-[#0b0e14]/80 flex items-center justify-between gap-2 text-xs tabular-nums shrink-0">
            <span className="text-[#838d9c]">Epoch #{publicView.epochId} · Testnet</span>
            <span className="font-mono text-[11px] text-[#cbd2de]">
              {activeContractId.slice(0, 6)}…{activeContractId.slice(-4)}
            </span>
          </div>
        </section>

        {/* ================================================================ */}
        {/* STAGE 03: PUBLIC STELLAR LEDGER (REDACTED PRIVACY + VERIFIED)    */}
        {/* ================================================================ */}
        <section className="veil-stage rounded-2xl overflow-hidden flex flex-col">
          <div className="h-12 px-5 border-b border-white/[0.05] flex items-center justify-between gap-2 shrink-0">
            <div className="flex items-center gap-2">
              <span className="font-mono text-[11px] text-[#6e7785]">03</span>
              <Eye className="h-3.5 w-3.5 text-[#8f99a8]" />
              <h2 className="text-[13px] font-medium text-[#e4e7ec] tracking-tight">
                Public Stellar Ledger
              </h2>
            </div>
            <span className="rounded border border-emerald-400/20 bg-emerald-400/[0.08] px-2 py-0.5 font-mono text-[11px] text-emerald-400">
              0B Leaked
            </span>
          </div>

          <div className="flex-1 flex flex-col">
            {/* Redacted Privacy Fields */}
            <div className="px-5 py-4 border-b border-white/[0.05]">
              <div className="text-[10px] font-mono uppercase tracking-[0.09em] text-[#7c8594] mb-3">
                Hidden From Block Explorers & MEV
              </div>
              <div className="space-y-2.5">
                {redactedFields.map((f) => (
                  <div key={f.label} className="flex items-center justify-between gap-3">
                    <span className="text-xs text-[#9ca3b2]">{f.label}</span>
                    <span
                      aria-label="Redacted on-chain"
                      className={`veil-redacted inline-flex items-center justify-center ${f.width} h-5 rounded px-2 font-mono text-[10px] text-[#7c8594] select-none`}
                    >
                      REDACTED
                    </span>
                  </div>
                ))}
              </div>
            </div>

            {/* Publicly Verified ZK Commitments */}
            <div className="px-5 py-4 flex-1 flex flex-col justify-center">
              <div className="flex items-center justify-between gap-2 mb-3">
                <span className="text-[10px] font-mono uppercase tracking-[0.09em] text-[#7c8594]">
                  Verified On-Chain Commitments
                </span>
                <span
                  className={`font-mono text-[11px] ${
                    publicView.settled ? 'text-emerald-400/90' : 'text-[#7c8594]'
                  }`}
                >
                  {publicView.settled ? 'BN254 Valid' : 'Awaiting Proof'}
                </span>
              </div>

              <div className="divide-y divide-white/[0.04]">
                {onChainRows.map((row) => (
                  <div
                    key={row.key}
                    className="py-2.5 flex items-center justify-between gap-2 text-xs"
                  >
                    <span className="text-[#8d96a6] shrink-0">{row.label}</span>
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="font-mono text-[11px] text-[#d5dbe6] truncate">
                        {row.display}
                      </span>
                      <button
                        onClick={() => copyValue(row.key, row.raw)}
                        disabled={!row.raw || row.display === '—'}
                        title={`Copy ${row.label}`}
                        className="text-[#6e7785] hover:text-[#e4e7ec] transition disabled:opacity-25 shrink-0"
                      >
                        {copiedKey === row.key ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Unified Footer Band */}
          <div className="h-[52px] px-5 border-t border-white/[0.05] bg-[#0c0f15]/75 flex items-center justify-between gap-2 text-xs shrink-0">
            {publicView.explorerUrl ? (
              <a
                href={publicView.explorerUrl}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 font-medium text-[#cbd2de] hover:text-[#f1f3f7] transition"
              >
                <span>Inspect Groth16 Tx</span>
                <ArrowUpRight className="h-3.5 w-3.5 text-[#8d96a6]" />
              </a>
            ) : (
              <span className="text-[#6e7785]">Awaiting on-chain tx</span>
            )}

            {privateView.withdrawTxUrl && (
              <a
                href={privateView.withdrawTxUrl}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 font-mono text-[11px] text-[#8d96a6] hover:text-[#e4e7ec] transition"
              >
                <span>ML-DSA-65 Exit</span>
                <ArrowUpRight className="h-3 w-3" />
              </a>
            )}
          </div>
        </section>
      </div>
    </div>
  );
};
