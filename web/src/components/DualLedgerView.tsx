import React from 'react';
import { Eye, EyeOff, Lock, ExternalLink, CheckCircle2 } from 'lucide-react';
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
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
      {/* LEFT: PUBLIC CHAIN VIEW */}
      <div className="rounded-2xl border border-slate-800/90 bg-[#0b0f16] p-6 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between mb-5">
            <div className="flex items-center gap-2.5">
              <Eye className="h-4 w-4 text-slate-400" />
              <h3 className="text-sm font-semibold text-slate-100">Public Stellar Ledger</h3>
            </div>
            <div className="flex items-center gap-2">
              <span className="rounded-full bg-emerald-500/10 border border-emerald-500/25 px-2.5 py-0.5 font-mono text-[10px] text-emerald-300">
                0B Leaked
              </span>
              <span className="rounded-full bg-slate-800/90 px-2.5 py-0.5 font-mono text-[11px] text-slate-300">
                {publicView.settled ? 'BN254 Verified' : 'Awaiting Proof'}
              </span>
            </div>
          </div>

          {/* 4 Redacted Pills */}
          <div className="grid grid-cols-2 gap-2.5 mb-5">
            {['Counterparties', 'Trade Direction', 'Limit & Exec Price', 'Lot Size'].map((field) => (
              <div
                key={field}
                className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-slate-950/70 px-3 py-2.5"
              >
                <span className="text-xs text-slate-400">{field}</span>
                <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-500">
                  <EyeOff className="h-3 w-3" /> Hidden
                </span>
              </div>
            ))}
          </div>

          {/* Compact Hash Readout */}
          <div className="space-y-2 rounded-xl border border-slate-800/70 bg-[#070a0f] p-4 font-mono text-xs">
            {[
              ['ASP Root', publicView.aspRoot ? formatShortHex(publicView.aspRoot, 6) : '—', 'text-slate-300'],
              ['Nullifiers', publicView.buyerNullifier ? `${formatShortHex(publicView.buyerNullifier, 4)} · ${formatShortHex(publicView.sellerNullifier || '', 4)}` : '—', 'text-amber-300/90'],
              ['New Notes', publicView.newBuyerNote ? `${formatShortHex(publicView.newBuyerNote, 4)} · ${formatShortHex(publicView.newSellerNote || '', 4)}` : '—', 'text-emerald-300/90'],
              ['Balance Root', publicView.newBalRoot ? formatShortHex(publicView.newBalRoot, 6) : '—', 'text-slate-200'],
            ].map(([k, v, cls]) => (
              <div key={k} className="flex items-center justify-between gap-3">
                <span className="text-slate-500">{k}</span>
                <span className={cls}>{v}</span>
              </div>
            ))}
          </div>
        </div>

        {publicView.explorerUrl && (
          <a
            href={publicView.explorerUrl}
            target="_blank"
            rel="noreferrer"
            className="mt-5 inline-flex items-center justify-center gap-1.5 rounded-xl border border-slate-800 bg-slate-900/80 px-4 py-2.5 text-xs font-medium text-slate-200 hover:border-emerald-500/40 hover:text-emerald-300 transition"
          >
            Inspect On-Chain Settlement
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
        )}
      </div>

      {/* RIGHT: PRIVATE DESK VIEW */}
      <div className="rounded-2xl border border-emerald-500/25 bg-gradient-to-b from-[#0c1714] to-[#0b0f16] p-6 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between mb-5">
            <div className="flex items-center gap-2.5">
              <Lock className="h-4 w-4 text-emerald-400" />
              <h3 className="text-sm font-semibold text-emerald-50">Private Institutional Desks</h3>
            </div>
            <span className="rounded-full bg-emerald-500/15 border border-emerald-500/30 px-2.5 py-0.5 font-mono text-[11px] text-emerald-300">
              Local Witness
            </span>
          </div>

          <div className="space-y-3 mb-5">
            {/* Desk Alpha */}
            <div className="rounded-xl border border-emerald-500/20 bg-black/30 p-4">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-semibold text-indigo-300">
                  Desk Alpha · Buyer
                </span>
                <span className="font-mono text-[11px] text-slate-500">
                  {privateView.alphaMuxedW.slice(0, 8)}…{privateView.alphaMuxedW.slice(-5)}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-4 font-mono">
                <div>
                  <div className="text-[11px] text-slate-500">XLM Margin</div>
                  <div className="text-sm text-slate-100 mt-0.5">
                    {formatFixed7(privateView.alphaPreQuote, 2)}
                    {privateView.settled && (
                      <span className="text-emerald-400"> → {formatFixed7(privateView.alphaPostQuote, 2)}</span>
                    )}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-500">tUSTB Treasury</div>
                  <div className="text-sm text-slate-100 mt-0.5">
                    {formatFixed7(privateView.alphaPreBase, 2)}
                    {privateView.settled && (
                      <span className="text-emerald-400 font-semibold"> → {formatFixed7(privateView.alphaPostBase, 2)}</span>
                    )}
                  </div>
                </div>
              </div>
            </div>

            {/* Desk Beta */}
            <div className="rounded-xl border border-emerald-500/20 bg-black/30 p-4">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-semibold text-sky-300">
                  Desk Beta · Dealer
                </span>
                <span className="font-mono text-[11px] text-slate-500">
                  {privateView.betaMuxedW.slice(0, 8)}…{privateView.betaMuxedW.slice(-5)}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-4 font-mono">
                <div>
                  <div className="text-[11px] text-slate-500">XLM Proceeds</div>
                  <div className="text-sm text-slate-100 mt-0.5">
                    {formatFixed7(privateView.betaPreQuote, 2)}
                    {privateView.settled && (
                      <span className="text-emerald-400 font-semibold"> → {formatFixed7(privateView.betaPostQuote, 2)}</span>
                    )}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-500">tUSTB Inventory</div>
                  <div className="text-sm text-slate-100 mt-0.5">
                    {formatFixed7(privateView.betaPreBase, 2)}
                    {privateView.settled && (
                      <span className="text-emerald-400"> → {formatFixed7(privateView.betaPostBase, 2)}</span>
                    )}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Match KPI Strip */}
          <div className="grid grid-cols-3 gap-3 rounded-xl border border-slate-800/70 bg-[#070a0f] p-3.5 font-mono text-center">
            <div>
              <div className="text-[10px] text-slate-500 uppercase">Fill</div>
              <div className="text-sm font-semibold text-slate-100 mt-0.5">
                {formatFixed7(privateView.fillSize, 2)} tUSTB
              </div>
            </div>
            <div>
              <div className="text-[10px] text-slate-500 uppercase">Price</div>
              <div className="text-sm font-semibold text-emerald-300 mt-0.5">
                {formatFixed7(privateView.execPrice, 4)}
              </div>
            </div>
            <div>
              <div className="text-[10px] text-slate-500 uppercase">Notional</div>
              <div className="text-sm font-semibold text-amber-300 mt-0.5">
                {formatFixed7(privateView.notional, 2)} XLM
              </div>
            </div>
          </div>
        </div>

        {privateView.withdrawn && privateView.withdrawTxUrl && (
          <div className="mt-5 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 flex items-center justify-between text-xs">
            <span className="inline-flex items-center gap-2 text-emerald-200">
              <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              ML-DSA-65 Exit: <strong>{formatFixed7(privateView.deliveredTustb ?? privateView.alphaPostBase, 2)} tUSTB</strong> on-chain
            </span>
            <a
              href={privateView.withdrawTxUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 font-mono text-emerald-300 hover:underline"
            >
              Tx <ExternalLink className="h-3 w-3" />
            </a>
          </div>
        )}
      </div>
    </div>
  );
};
