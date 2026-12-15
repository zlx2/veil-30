import React from 'react';
import { ShieldAlert, ShieldCheck, Play, Loader2, Zap } from 'lucide-react';

export interface AttackResult {
  id: string;
  status: 'idle' | 'running' | 'rejected' | 'error';
  rawError?: string;
  elapsedMs?: number;
}

interface AttackLabProps {
  targetContractId: string;
  isReferenceTarget: boolean;
  readyForPreSettleAttacks: boolean;
  readyForReplayAttack: boolean;
  results: Record<string, AttackResult>;
  onRunAttack: (id: 'insolvency' | 'oracle' | 'mldsa' | 'replay') => void;
  onRunAllAttacks: () => void;
}

const ATTACK_CARDS = [
  {
    id: 'insolvency' as const,
    pill: 'BN254 Pairing',
    title: 'Tampered Balance Note',
    desc: 'Inflated shielded note against native BN254 Groth16 verifier',
    gate: 'Error #29 · InvalidGroth16Proof',
    requiresSettled: false,
  },
  {
    id: 'oracle' as const,
    pill: 'RedStone ±5%',
    title: '+10% Oracle Collar Breach',
    desc: 'Execution price pushed outside live RedStone fair price band',
    gate: 'Error #28 · OracleCollarViolation',
    requiresSettled: false,
  },
  {
    id: 'mldsa' as const,
    pill: 'CAP-87 FIPS-204',
    title: '1-Bit Flipped ML-DSA-65 Sig',
    desc: 'Single-bit tamper inside 3,309B post-quantum quote signature',
    gate: 'CAP-87 · Crypto InvalidInput',
    requiresSettled: false,
  },
  {
    id: 'replay' as const,
    pill: 'Nullifier Set',
    title: 'Historical Quote Replay',
    desc: 'Re-submits spent unlinkable quote & balance nullifier',
    gate: 'Error #21 · QuoteNullifierSpent',
    requiresSettled: true,
  },
];

export const AttackLab: React.FC<AttackLabProps> = ({
  targetContractId,
  isReferenceTarget,
  readyForPreSettleAttacks,
  readyForReplayAttack,
  results,
  onRunAttack,
  onRunAllAttacks,
}) => {
  const anyRunning = Object.values(results).some((r) => r.status === 'running');

  return (
    <div className="space-y-4 veil-enter">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="h-7 w-7 rounded-lg bg-rose-500/15 border border-rose-500/30 flex items-center justify-center">
            <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
          </div>
          <h3 className="text-sm font-semibold text-slate-100 tracking-tight">
            Live Soroban VM Cryptographic Attack Tests
          </h3>
          <span className="rounded-md border border-slate-800 bg-[#070a10] px-2.5 py-0.5 font-mono text-[11px] text-slate-400">
            {isReferenceTarget ? 'Ref' : 'Live'} · {targetContractId.slice(0, 6)}…{targetContractId.slice(-4)}
          </span>
        </div>

        <button
          onClick={onRunAllAttacks}
          disabled={!readyForPreSettleAttacks || anyRunning}
          className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/45 bg-gradient-to-b from-rose-500/20 to-rose-600/15 px-4 py-2 text-xs font-semibold text-rose-100 shadow-sm shadow-rose-950/50 hover:border-rose-400/60 hover:from-rose-500/30 transition active:scale-[0.98] disabled:opacity-40 disabled:cursor-not-allowed"
        >
          {anyRunning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
          Fire All Live Attacks
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {ATTACK_CARDS.map((card) => {
          const r = results[card.id] || { id: card.id, status: 'idle' };
          const enabled = card.requiresSettled ? readyForReplayAttack : readyForPreSettleAttacks;
          const isBlocked = r.status === 'rejected';
          return (
            <div
              key={card.id}
              className={`rounded-2xl p-5 flex flex-col justify-between gap-4 transition-all duration-200 ${
                isBlocked ? 'veil-card-emerald' : 'veil-card'
              }`}
            >
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 mb-1.5">
                    <span className="rounded bg-slate-900/90 border border-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                      {card.pill}
                    </span>
                  </div>
                  <h4 className="text-sm font-semibold text-slate-100 tracking-tight">{card.title}</h4>
                  <p className="text-xs text-slate-400 mt-1 leading-relaxed">{card.desc}</p>
                  <div className="font-mono text-[11px] text-slate-500 mt-2">{card.gate}</div>
                </div>
                <button
                  onClick={() => onRunAttack(card.id)}
                  disabled={!enabled || r.status === 'running'}
                  className="inline-flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20 hover:border-rose-400/60 transition active:scale-[0.97] disabled:opacity-35 shrink-0"
                >
                  {r.status === 'running' ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3 w-3" />
                  )}
                  Fire
                </button>
              </div>

              {isBlocked && (
                <div className="veil-enter rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2.5 flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-300 shrink-0">
                    <ShieldCheck className="h-4 w-4 text-emerald-400" /> Blocked On-Chain
                    {r.elapsedMs !== undefined && (
                      <span className="font-mono text-[10px] font-normal text-emerald-300/70 tabular-nums">
                        ({r.elapsedMs}ms)
                      </span>
                    )}
                  </span>
                  <span
                    className="font-mono text-[11px] text-rose-300 bg-black/30 rounded px-1.5 py-0.5 truncate"
                    title={r.rawError}
                  >
                    {r.rawError}
                  </span>
                </div>
              )}

              {r.status === 'error' && (
                <div className="veil-enter rounded-xl border border-amber-500/30 bg-amber-950/30 px-3 py-2 text-xs font-mono text-amber-200">
                  {r.rawError}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
