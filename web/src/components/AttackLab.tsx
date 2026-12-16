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
    primitive: 'BN254 Groth16 Pairing',
    title: 'Tampered Balance Note',
    desc: 'Mutates new_buyer_note (+1) on a 22,145-constraint proof against native BN254.',
    gate: 'Error #29 · InvalidGroth16Proof',
    requiresSettled: false,
  },
  {
    id: 'oracle' as const,
    primitive: 'RedStone ±5% Collar',
    title: '+10% Oracle Collar Breach',
    desc: 'Pushes execution bounds outside the live RedStone XLM/USD fair price band.',
    gate: 'Error #28 · OracleCollarViolation',
    requiresSettled: false,
  },
  {
    id: 'mldsa' as const,
    primitive: 'CAP-87 FIPS-204',
    title: '1-Bit Flipped ML-DSA-65 Sig',
    desc: 'Flips 1 bit inside the real registered 3,309B post-quantum quote signature.',
    gate: 'CAP-87 · Crypto InvalidInput',
    requiresSettled: false,
  },
  {
    id: 'replay' as const,
    primitive: 'Unlinkable Nullifier Set',
    title: 'Historical Quote Replay',
    desc: 'Replays a spent quote & balance nullifier from a settled dark-pool fill.',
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
    <section className="veil-stage rounded-2xl overflow-hidden veil-enter">
      {/* Unified Header Bar */}
      <div className="px-5 py-4 border-b border-white/[0.06] bg-[#0d1016]/90 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <ShieldAlert className="h-4 w-4 text-[#98a1b0]" />
          <h3 className="text-[14px] font-medium text-[#e4e7ec] tracking-tight">
            Live Soroban VM Cryptographic Attack Tests
          </h3>
          <span className="font-mono text-[11px] text-[#7c8594]">
            {isReferenceTarget ? 'Ref' : 'Live'} · {targetContractId.slice(0, 6)}…{targetContractId.slice(-4)}
          </span>
        </div>

        <button
          onClick={onRunAllAttacks}
          disabled={!readyForPreSettleAttacks || anyRunning}
          className="veil-btn-primary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium disabled:opacity-40 disabled:cursor-not-allowed"
        >
          {anyRunning ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <Zap className="h-3.5 w-3.5" />
          )}
          Fire All Live Attacks
        </button>
      </div>

      {/* Monolithic 2x2 Architectural Grid (No stacked box clutter) */}
      <div className="grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 border-collapse">
        {ATTACK_CARDS.map((card, i) => {
          const r = results[card.id] || { id: card.id, status: 'idle' };
          const enabled = card.requiresSettled ? readyForReplayAttack : readyForPreSettleAttacks;
          const isBlocked = r.status === 'rejected';
          const borderClasses = `${i >= 2 ? 'md:border-t md:border-white/[0.06]' : ''} ${
            i % 2 === 1 ? 'md:border-l md:border-white/[0.06]' : ''
          }`;
          return (
            <div
              key={card.id}
              className={`p-5 sm:p-6 flex flex-col justify-between gap-4 ${borderClasses}`}
            >
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="font-mono text-[11px] text-[#7c8594] mb-1.5">
                    {card.primitive}
                  </div>
                  <h4 className="text-[15px] font-medium text-[#e4e7ec] tracking-tight">
                    {card.title}
                  </h4>
                  <p className="text-[13px] text-[#98a1b0] mt-1 leading-relaxed">{card.desc}</p>
                  <div className="font-mono text-[11px] text-[#7c8594] mt-2.5">{card.gate}</div>
                </div>

                <button
                  onClick={() => onRunAttack(card.id)}
                  disabled={!enabled || r.status === 'running'}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.09] bg-white/[0.03] px-3 py-1.5 text-xs font-medium text-[#cbd2de] hover:bg-white/[0.07] hover:text-[#e4e7ec] transition active:scale-[0.98] disabled:opacity-35 shrink-0"
                >
                  {r.status === 'running' ? (
                    <Loader2 className="h-3 w-3 animate-spin" />
                  ) : (
                    <Play className="h-3 w-3" />
                  )}
                  Fire
                </button>
              </div>

              {isBlocked ? (
                <div className="veil-enter rounded-lg border border-white/[0.06] bg-[#0b0e13] px-3.5 py-2.5 flex items-center justify-between gap-3">
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#dce1ea] shrink-0">
                    <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                    Rejected by VM
                    {r.elapsedMs !== undefined && (
                      <span className="font-mono text-[11px] font-normal text-[#7c8594] tabular-nums">
                        {r.elapsedMs}ms
                      </span>
                    )}
                  </span>
                  <span
                    className="font-mono text-[11px] text-rose-400/90 truncate"
                    title={r.rawError}
                  >
                    {r.rawError}
                  </span>
                </div>
              ) : r.status === 'error' ? (
                <div className="veil-enter rounded-lg border border-rose-500/25 bg-rose-500/[0.08] px-3 py-2 text-xs font-mono text-rose-300">
                  {r.rawError}
                </div>
              ) : (
                <div className="rounded-lg border border-dashed border-white/[0.06] px-3.5 py-2 text-[11px] font-mono text-[#6e7785]">
                  Ready · Executes live read-only Soroban VM simulation (~350ms)
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
};
