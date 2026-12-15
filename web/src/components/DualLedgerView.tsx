import React, { useState } from 'react';
import { Eye, EyeOff, Lock, ExternalLink, CheckCircle2, Copy, Check } from 'lucide-react';
import { formatFixed7, formatShortHex } from '../lib/crypto';

export interface PublicSettlementView {
  settled: boolean;
  txHash?: string;
  explorerUrl?: string;
  epochId: string;
  buyerNullifier?: string;
  sellerNullifier?: string;
  newBuyerNote?: string;
  newSellerNote?: string;
  newBalRoot?: string;
  aspRoot?: string;
  proofMinPrice?: bigint;
  proofMaxPrice?: bigint;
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
}

interface DualLedgerViewProps {
  publicView: PublicSettlementView;
  privateView: PrivateDeskView;
}

export const DualLedgerView: React.FC<DualLedgerViewProps> = ({ publicView, privateView }) => {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyValue = (label: string, raw?: string) => {
    if (!raw) return;
    const hex = /^\d+$/.test(raw) ? `0x${BigInt(raw).toString(16).padStart(64, '0')}` : raw;
    void navigator.clipboard?.writeText(hex);
    setCopiedKey(label);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
      {/* LEFT: PUBLIC CHAIN VIEW */}
      <div className="veil-card rounded-2xl p-6 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between gap-2 mb-5">
            <div className="flex items-center gap-2.5">
              <div className="h-7 w-7 rounded-lg bg-slate-800/80 border border-slate-700/70 flex items-center justify-center">
                <Eye className="h-3.5 w-3.5 text-slate-300" />
              </div>
              <h3 className="text-sm font-semibold text-slate-100 tracking-tight">
                Public Stellar Ledger
              </h3>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              <span className="whitespace-nowrap rounded-full bg-emerald-500/10 border border-emerald-500/30 px-2.5 py-0.5 font-mono text-[10px] font-medium text-emerald-300">
                0B Leaked
              </span>
              <span className="whitespace-nowrap rounded-full bg-slate-800/90 border border-slate-700/60 px-2.5 py-0.5 font-mono text-[10px] text-slate-300">
                {publicView.settled ? 'BN254 Verified' : 'Awaiting Proof'}
              </span>
            </div>
          </div>

          {/* 4 Hatched Redacted Cells */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 mb-5">
            {['Counterparties', 'Trade Direction', 'Limit & Exec Price', 'Lot Size'].map((field) => (
              <div
                key={field}
                className="veil-redacted flex items-center justify-between rounded-xl border border-slate-800/90 px-3.5 py-2.5"
              >
                <span className="text-xs text-slate-400">{field}</span>
                <span className="inline-flex items-center gap-1 rounded-md bg-slate-900/90 border border-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-500">
                  <EyeOff className="h-2.5 w-2.5" /> Hidden
                </span>
              </div>
            ))}
          </div>

          {/* Canonical 0x BN254 Hash Readout */}
          <div className="space-y-2.5 rounded-xl border border-slate-800/80 bg-[#06090e] p-4 font-mono text-xs">
            {[
              {
                k: 'ASP Root',
                display: publicView.aspRoot ? formatShortHex(publicView.aspRoot, 6) : '—',
                raw: publicView.aspRoot,
                cls: 'text-slate-300',
              },
              {
                k: 'Nullifiers',
                display: publicView.buyerNullifier
                  ? `${formatShortHex(publicView.buyerNullifier, 4)} · ${formatShortHex(publicView.sellerNullifier || '', 4)}`
                  : '—',
                raw: publicView.buyerNullifier,
                cls: 'text-amber-300/90',
              },
              {
                k: 'New Notes',
                display: publicView.newBuyerNote
                  ? `${formatShortHex(publicView.newBuyerNote, 4)} · ${formatShortHex(publicView.newSellerNote || '', 4)}`
                  : '—',
                raw: publicView.newBuyerNote,
                cls: 'text-emerald-300/90',
              },
              {
                k: 'Balance Root',
                display: publicView.newBalRoot ? formatShortHex(publicView.newBalRoot, 6) : '—',
                raw: publicView.newBalRoot,
                cls: 'text-slate-100',
              },
            ].map(({ k, display, raw, cls }) => (
              <div key={k} className="group flex items-center justify-between gap-3">
                <span className="text-slate-500">{k}</span>
                <div className="flex items-center gap-1.5 min-w-0">
                  <span className={`${cls} truncate`}>{display}</span>
                  {raw && (
                    <button
                      onClick={() => copyValue(k, raw)}
                      title={`Copy full 32-byte ${k} hex`}
                      className="opacity-40 group-hover:opacity-100 text-slate-400 hover:text-emerald-300 transition shrink-0"
                    >
                      {copiedKey === k ? (
                        <Check className="h-3 w-3 text-emerald-400" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>

        {publicView.explorerUrl && (
          <a
            href={publicView.explorerUrl}
            target="_blank"
            rel="noreferrer"
            className="mt-5 inline-flex items-center justify-center gap-1.5 rounded-xl border border-slate-800 bg-slate-900/80 px-4 py-2.5 text-xs font-medium text-slate-200 hover:border-emerald-500/45 hover:bg-slate-900 hover:text-emerald-300 transition"
          >
            Inspect On-Chain Settlement
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
        )}
      </div>

      {/* RIGHT: PRIVATE INSTITUTIONAL DESKS */}
      <div className="veil-card-emerald rounded-2xl p-6 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between gap-2 mb-5">
            <div className="flex items-center gap-2.5">
              <div className="h-7 w-7 rounded-lg bg-emerald-500/15 border border-emerald-500/35 flex items-center justify-center">
                <Lock className="h-3.5 w-3.5 text-emerald-400" />
              </div>
              <h3 className="text-sm font-semibold text-emerald-50 tracking-tight">
                Private Institutional Desks
              </h3>
            </div>
            <span className="rounded-full bg-emerald-500/15 border border-emerald-500/30 px-2.5 py-0.5 font-mono text-[10px] font-medium text-emerald-300">
              Local Witness
            </span>
          </div>

          <div className="space-y-3 mb-5">
            {/* Desk Alpha */}
            <div className="rounded-xl border border-emerald-500/20 bg-black/35 p-4">
              <div className="flex items-center justify-between mb-2.5">
                <span className="inline-flex items-center gap-2 text-xs font-semibold text-indigo-300">
                  <span className="h-1.5 w-1.5 rounded-full bg-indigo-400" />
                  Desk Alpha · Buyer
                </span>
                <span className="font-mono text-[10px] text-slate-500 bg-slate-950/80 border border-slate-800/80 rounded px-1.5 py-0.5">
                  {privateView.alphaMuxedW.slice(0, 8)}…{privateView.alphaMuxedW.slice(-5)}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-4 font-mono tabular-nums">
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-500">XLM Margin</div>
                  <div className="text-sm text-slate-200 mt-1 flex items-baseline gap-1.5 flex-wrap">
                    <span>{formatFixed7(privateView.alphaPreQuote, 2)}</span>
                    {privateView.settled && (
                      <>
                        <span className="text-slate-600">→</span>
                        <span className="text-emerald-300 font-semibold">
                          {formatFixed7(privateView.alphaPostQuote, 2)}
                        </span>
                        <span className="text-[10px] text-rose-400/80">
                          -{formatFixed7(privateView.notional, 2)}
                        </span>
                      </>
                    )}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-500">tUSTB Treasury</div>
                  <div className="text-sm text-slate-200 mt-1 flex items-baseline gap-1.5 flex-wrap">
                    <span>{formatFixed7(privateView.alphaPreBase, 2)}</span>
                    {privateView.settled && (
                      <>
                        <span className="text-slate-600">→</span>
                        <span className="text-emerald-300 font-semibold">
                          {formatFixed7(privateView.alphaPostBase, 2)}
                        </span>
                        <span className="text-[10px] text-emerald-400/90">
                          +{formatFixed7(privateView.fillSize, 2)}
                        </span>
                      </>
                    )}
                  </div>
                </div>
              </div>
            </div>

            {/* Desk Beta */}
            <div className="rounded-xl border border-emerald-500/20 bg-black/35 p-4">
              <div className="flex items-center justify-between mb-2.5">
                <span className="inline-flex items-center gap-2 text-xs font-semibold text-sky-300">
                  <span className="h-1.5 w-1.5 rounded-full bg-sky-400" />
                  Desk Beta · Dealer
                </span>
                <span className="font-mono text-[10px] text-slate-500 bg-slate-950/80 border border-slate-800/80 rounded px-1.5 py-0.5">
                  {privateView.betaMuxedW.slice(0, 8)}…{privateView.betaMuxedW.slice(-5)}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-4 font-mono tabular-nums">
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-500">XLM Proceeds</div>
                  <div className="text-sm text-slate-200 mt-1 flex items-baseline gap-1.5 flex-wrap">
                    <span>{formatFixed7(privateView.betaPreQuote, 2)}</span>
                    {privateView.settled && (
                      <>
                        <span className="text-slate-600">→</span>
                        <span className="text-emerald-300 font-semibold">
                          {formatFixed7(privateView.betaPostQuote, 2)}
                        </span>
                        <span className="text-[10px] text-emerald-400/90">
                          +{formatFixed7(privateView.notional, 2)}
                        </span>
                      </>
                    )}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-500">tUSTB Inventory</div>
                  <div className="text-sm text-slate-200 mt-1 flex items-baseline gap-1.5 flex-wrap">
                    <span>{formatFixed7(privateView.betaPreBase, 2)}</span>
                    {privateView.settled && (
                      <>
                        <span className="text-slate-600">→</span>
                        <span className="text-emerald-300 font-semibold">
                          {formatFixed7(privateView.betaPostBase, 2)}
                        </span>
                        <span className="text-[10px] text-rose-400/80">
                          -{formatFixed7(privateView.fillSize, 2)}
                        </span>
                      </>
                    )}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Match KPI Strip */}
          <div className="grid grid-cols-3 divide-x divide-slate-800/80 rounded-xl border border-slate-800/80 bg-[#06090e] py-3 font-mono text-center tabular-nums">
            <div className="px-2">
              <div className="text-[10px] text-slate-500 uppercase tracking-wider">Fill</div>
              <div className="text-sm font-semibold text-slate-100 mt-0.5">
                {formatFixed7(privateView.fillSize, 2)} tUSTB
              </div>
            </div>
            <div className="px-2">
              <div className="text-[10px] text-slate-500 uppercase tracking-wider">Exec Price</div>
              <div className="text-sm font-semibold text-emerald-300 mt-0.5">
                {formatFixed7(privateView.execPrice, 4)}
              </div>
            </div>
            <div className="px-2">
              <div className="text-[10px] text-slate-500 uppercase tracking-wider">Notional</div>
              <div className="text-sm font-semibold text-amber-300 mt-0.5">
                {formatFixed7(privateView.notional, 2)} XLM
              </div>
            </div>
          </div>
        </div>

        {privateView.withdrawn && privateView.withdrawTxUrl && (
          <div className="mt-5 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 flex items-center justify-between gap-2 text-xs veil-enter">
            <span className="inline-flex items-center gap-2 text-emerald-100">
              <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
              <span>
                ML-DSA-65 Exit:{' '}
                <strong className="font-mono text-emerald-300">
                  {formatFixed7(privateView.deliveredTustb ?? privateView.alphaPostBase, 2)} tUSTB
                </strong>{' '}
                on-chain
              </span>
            </span>
            <a
              href={privateView.withdrawTxUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 font-mono text-emerald-300 hover:text-emerald-200 hover:underline shrink-0"
            >
              Tx <ExternalLink className="h-3 w-3" />
            </a>
          </div>
        )}
      </div>
    </div>
  );
};
