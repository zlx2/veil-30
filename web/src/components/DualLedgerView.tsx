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
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {/* LEFT: PUBLIC STELLAR LEDGER */}
      <div className="veil-surface rounded-xl p-5 sm:p-6 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between gap-2 mb-5">
            <div className="flex items-center gap-2">
              <Eye className="h-4 w-4 text-zinc-400" />
              <h3 className="text-[14px] font-medium text-zinc-100 tracking-tight">
                Public Stellar Ledger
              </h3>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              <span className="whitespace-nowrap rounded-md border border-white/[0.08] bg-white/[0.03] px-2 py-0.5 text-[11px] font-medium text-emerald-400">
                0B Leaked
              </span>
              <span className="whitespace-nowrap rounded-md border border-white/[0.08] bg-white/[0.03] px-2 py-0.5 text-[11px] text-zinc-400">
                {publicView.settled ? 'BN254 Verified' : 'Awaiting Proof'}
              </span>
            </div>
          </div>

          {/* 4 Hidden On-Chain Fields */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 mb-4">
            {['Counterparties', 'Trade Direction', 'Limit & Exec Price', 'Lot Size'].map((field) => (
              <div
                key={field}
                className="veil-well flex items-center justify-between rounded-lg px-3.5 py-2.5"
              >
                <span className="text-xs text-zinc-400">{field}</span>
                <span className="inline-flex items-center gap-1 text-[11px] text-zinc-500">
                  <EyeOff className="h-3 w-3" /> Hidden
                </span>
              </div>
            ))}
          </div>

          {/* Canonical 0x BN254 Hashes — Clean Monochrome */}
          <div className="veil-well rounded-lg divide-y divide-white/[0.05] px-4">
            {[
              {
                k: 'ASP Root',
                display: publicView.aspRoot ? formatShortHex(publicView.aspRoot, 6) : '—',
                raw: publicView.aspRoot,
              },
              {
                k: 'Nullifiers',
                display: publicView.buyerNullifier
                  ? `${formatShortHex(publicView.buyerNullifier, 4)} · ${formatShortHex(publicView.sellerNullifier || '', 4)}`
                  : '—',
                raw: publicView.buyerNullifier,
              },
              {
                k: 'New Notes',
                display: publicView.newBuyerNote
                  ? `${formatShortHex(publicView.newBuyerNote, 4)} · ${formatShortHex(publicView.newSellerNote || '', 4)}`
                  : '—',
                raw: publicView.newBuyerNote,
              },
              {
                k: 'Balance Root',
                display: publicView.newBalRoot ? formatShortHex(publicView.newBalRoot, 6) : '—',
                raw: publicView.newBalRoot,
              },
            ].map(({ k, display, raw }) => (
              <div key={k} className="group flex items-center justify-between gap-3 py-2.5 text-xs">
                <span className="text-zinc-500">{k}</span>
                <div className="flex items-center gap-2 min-w-0">
                  <span className="font-mono text-zinc-200 truncate">{display}</span>
                  {raw && (
                    <button
                      onClick={() => copyValue(k, raw)}
                      title={`Copy full 32-byte ${k} hex`}
                      className="text-zinc-600 hover:text-zinc-200 transition shrink-0"
                    >
                      {copiedKey === k ? (
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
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
            className="mt-4 inline-flex items-center justify-center gap-1.5 rounded-lg border border-white/[0.09] bg-white/[0.03] px-4 py-2.5 text-xs font-medium text-zinc-200 hover:bg-white/[0.06] hover:text-white transition"
          >
            Inspect On-Chain Settlement
            <ExternalLink className="h-3.5 w-3.5 text-zinc-400" />
          </a>
        )}
      </div>

      {/* RIGHT: PRIVATE INSTITUTIONAL DESKS */}
      <div className="veil-surface rounded-xl p-5 sm:p-6 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between gap-2 mb-5">
            <div className="flex items-center gap-2">
              <Lock className="h-4 w-4 text-zinc-300" />
              <h3 className="text-[14px] font-medium text-zinc-100 tracking-tight">
                Private Institutional Desks
              </h3>
            </div>
            <span className="rounded-md border border-white/[0.08] bg-white/[0.03] px-2 py-0.5 text-[11px] text-zinc-400">
              Local Witness
            </span>
          </div>

          <div className="space-y-3 mb-4">
            {/* Desk Alpha */}
            <div className="veil-well rounded-lg p-4">
              <div className="flex items-center justify-between mb-3">
                <span className="text-xs font-medium text-zinc-200">Desk Alpha · Buyer</span>
                <span className="font-mono text-[11px] text-zinc-500">
                  {privateView.alphaMuxedW.slice(0, 8)}…{privateView.alphaMuxedW.slice(-5)}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-4 tabular-nums">
                <div>
                  <div className="text-[11px] text-zinc-500">XLM Margin</div>
                  <div className="font-mono text-sm text-zinc-100 mt-1 flex items-baseline gap-1.5 flex-wrap">
                    <span className="text-zinc-400">{formatFixed7(privateView.alphaPreQuote, 2)}</span>
                    {privateView.settled && (
                      <>
                        <span className="text-zinc-600">→</span>
                        <span className="font-medium text-zinc-50">
                          {formatFixed7(privateView.alphaPostQuote, 2)}
                        </span>
                        <span className="text-[11px] text-zinc-500">
                          -{formatFixed7(privateView.notional, 2)}
                        </span>
                      </>
                    )}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-zinc-500">tUSTB Treasury</div>
                  <div className="font-mono text-sm text-zinc-100 mt-1 flex items-baseline gap-1.5 flex-wrap">
                    <span className="text-zinc-400">{formatFixed7(privateView.alphaPreBase, 2)}</span>
                    {privateView.settled && (
                      <>
                        <span className="text-zinc-600">→</span>
                        <span className="font-medium text-zinc-50">
                          {formatFixed7(privateView.alphaPostBase, 2)}
                        </span>
                        <span className="text-[11px] text-emerald-400">
                          +{formatFixed7(privateView.fillSize, 2)}
                        </span>
                      </>
                    )}
                  </div>
                </div>
              </div>
            </div>

            {/* Desk Beta */}
            <div className="veil-well rounded-lg p-4">
              <div className="flex items-center justify-between mb-3">
                <span className="text-xs font-medium text-zinc-200">Desk Beta · Dealer</span>
                <span className="font-mono text-[11px] text-zinc-500">
                  {privateView.betaMuxedW.slice(0, 8)}…{privateView.betaMuxedW.slice(-5)}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-4 tabular-nums">
                <div>
                  <div className="text-[11px] text-zinc-500">XLM Proceeds</div>
                  <div className="font-mono text-sm text-zinc-100 mt-1 flex items-baseline gap-1.5 flex-wrap">
                    <span className="text-zinc-400">{formatFixed7(privateView.betaPreQuote, 2)}</span>
                    {privateView.settled && (
                      <>
                        <span className="text-zinc-600">→</span>
                        <span className="font-medium text-zinc-50">
                          {formatFixed7(privateView.betaPostQuote, 2)}
                        </span>
                        <span className="text-[11px] text-emerald-400">
                          +{formatFixed7(privateView.notional, 2)}
                        </span>
                      </>
                    )}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-zinc-500">tUSTB Inventory</div>
                  <div className="font-mono text-sm text-zinc-100 mt-1 flex items-baseline gap-1.5 flex-wrap">
                    <span className="text-zinc-400">{formatFixed7(privateView.betaPreBase, 2)}</span>
                    {privateView.settled && (
                      <>
                        <span className="text-zinc-600">→</span>
                        <span className="font-medium text-zinc-50">
                          {formatFixed7(privateView.betaPostBase, 2)}
                        </span>
                        <span className="text-[11px] text-zinc-500">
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
          <div className="veil-well grid grid-cols-3 divide-x divide-white/[0.06] rounded-lg py-3 text-center tabular-nums">
            <div className="px-2">
              <div className="text-[11px] text-zinc-500">Fill</div>
              <div className="font-mono text-sm font-medium text-zinc-100 mt-0.5">
                {formatFixed7(privateView.fillSize, 2)} tUSTB
              </div>
            </div>
            <div className="px-2">
              <div className="text-[11px] text-zinc-500">Exec Price</div>
              <div className="font-mono text-sm font-medium text-zinc-100 mt-0.5">
                {formatFixed7(privateView.execPrice, 4)}
              </div>
            </div>
            <div className="px-2">
              <div className="text-[11px] text-zinc-500">Notional</div>
              <div className="font-mono text-sm font-medium text-zinc-100 mt-0.5">
                {formatFixed7(privateView.notional, 2)} XLM
              </div>
            </div>
          </div>
        </div>

        {privateView.withdrawn && privateView.withdrawTxUrl && (
          <div className="mt-4 rounded-lg border border-white/[0.09] bg-white/[0.03] px-4 py-2.5 flex items-center justify-between gap-2 text-xs veil-enter">
            <span className="inline-flex items-center gap-2 text-zinc-200">
              <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
              <span>
                ML-DSA-65 Exit:{' '}
                <strong className="font-mono text-zinc-50">
                  {formatFixed7(privateView.deliveredTustb ?? privateView.alphaPostBase, 2)} tUSTB
                </strong>{' '}
                delivered on-chain
              </span>
            </span>
            <a
              href={privateView.withdrawTxUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 font-mono text-zinc-400 hover:text-zinc-100 transition shrink-0"
            >
              Tx <ExternalLink className="h-3 w-3" />
            </a>
          </div>
        )}
      </div>
    </div>
  );
};
