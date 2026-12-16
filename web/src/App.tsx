import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Address, Keypair, nativeToScVal, xdr } from '@stellar/stellar-sdk';
import type { Groth16ProofJson } from 'snarkjs';
import {
  Shield,
  Play,
  SlidersHorizontal,
  RotateCcw,
  KeyRound,
  Cpu,
  LogOut,
  CheckCircle2,
  Loader2,
  ExternalLink,
  RefreshCw,
  ArrowRight,
  ArrowUpRight,
  ShieldAlert,
  BarChart3,
  Layers,
  Copy,
  Check,
} from 'lucide-react';
import referenceReceipt from './config/reference-receipt.json';
import {
  ASP_TREE_DEPTH,
  BAL_TREE_DEPTH,
  CTX_QUOTE,
  CTX_WITHDRAW,
  PRICE_SCALE,
  QUOTE_TREE_DEPTH,
  PoseidonMerkleTree,
  buildCommitQuoteMessage,
  buildWithdrawMessage,
  createBrowserPoseidonOps,
  formatFixed7,
  generateMlDsa65Keypair,
  randomFieldSalt,
  signMlDsa65,
  type MlDsaKeypair,
  type PoseidonOps,
} from './lib/crypto';
import {
  generateSettlementProof,
  loadVerificationKey,
  warmCircuitArtifacts,
} from './lib/prover';
import {
  NETWORK_ID,
  TESTNET_CONFIG,
  deployFreshClearinghouseAtomic,
  encodeDeskOnboardingVec,
  encodeMuxedContractAddress,
  encodeProofScVal,
  encodeSettlementPublicInputsScVal,
  fetchLatestLedgerTelemetry,
  fetchLiveRedStoneCollar,
  fundViaFriendbot,
  invokeContractSend,
  simulateContractRead,
  simulateExpectOnChainRejection,
  type LedgerTelemetry,
  type LiveOracleCollar,
  type SettlementPublicInputsPayload,
} from './lib/stellar';
import { CollarGauge } from './components/CollarGauge';
import {
  DualLedgerView,
  type PrivateDeskView,
  type PublicSettlementView,
} from './components/DualLedgerView';
import { AttackLab, type AttackResult } from './components/AttackLab';
import { TelemetryPanel, type TelemetryStats } from './components/TelemetryPanel';

type Stage = 'reference' | 'launching' | 'funded' | 'quoted' | 'settled' | 'withdrawn';
type ActiveTab = 'desk' | 'attacks' | 'audit';

interface LogEntry {
  id: number;
  time: string;
  label: string;
  detail: string;
  txUrl?: string;
  tone: 'info' | 'ok' | 'warn' | 'err';
}

interface LiveSession {
  adminKp: Keypair;
  betaKp: Keypair;
  exitKp: Keypair;
  exitFundingPromise: Promise<void>;
  clearinghouseId: string;
  ops: PoseidonOps;
  aspTree: PoseidonMerkleTree;
  quoteTree: PoseidonMerkleTree;
  balTree: PoseidonMerkleTree;
  epochId: bigint;
  alphaDeskId: bigint;
  betaDeskId: bigint;
  alphaPq: MlDsaKeypair;
  betaPq: MlDsaKeypair;
  alphaAspIdx: number;
  betaAspIdx: number;
  alphaBalIdx: number;
  betaBalIdx: number;
  alphaMuxedW: string;
  betaMuxedW: string;
  alphaOldQuote: bigint;
  betaOldBase: bigint;
  alphaOldSalt: bigint;
  betaOldSalt: bigint;
  alphaOldNote: bigint;
  betaOldNote: bigint;
  txHashes: Record<string, string>;
  quoted?: {
    buyerLimitPrice: bigint;
    sellerLimitPrice: bigint;
    execPrice: bigint;
    fillSize: bigint;
    notional: bigint;
    notionalRem: bigint;
    proofMinPrice: bigint;
    proofMaxPrice: bigint;
    buyerQuoteSalt: bigint;
    sellerQuoteSalt: bigint;
    buyerQuoteBody: bigint;
    sellerQuoteBody: bigint;
    buyerQuoteComm: bigint;
    sellerQuoteComm: bigint;
    buyerQuoteIdx: number;
    sellerQuoteIdx: number;
    quoteRoot: bigint;
    buyerQuoteNullifier: bigint;
    sellerQuoteNullifier: bigint;
    oracleSnapshot: LiveOracleCollar;
  };
  settled?: {
    proof: Groth16ProofJson;
    publicSignals: string[];
    pubInputs: SettlementPublicInputsPayload;
    alphaNewSalt: bigint;
    betaNewSalt: bigint;
    buyerNewQuote: bigint;
    buyerNewBase: bigint;
    sellerNewQuote: bigint;
    sellerNewBase: bigint;
    newBuyerIdx: number;
    newSellerIdx: number;
    newBalRoot: bigint;
    txHash: string;
    explorerUrl: string;
  };
  withdrawn?: {
    destPubKey: string;
    txHash: string;
    explorerUrl: string;
    deliveredTustb: bigint;
  };
}

/** Extracts the crisp Soroban host error token (e.g. "Error(Contract, #29)") from a full VM trace. */
function summarizeSorobanError(raw: string): string {
  const m = raw.match(/Error\((Contract|Crypto|Auth|Storage),\s*(#\d+|[A-Za-z0-9_]+)\)/);
  if (m) return `HostError: ${m[0]}`;
  return raw.slice(0, 72);
}

/** Pre-populates the Audit tab with all 6 live verified Reference Testnet lifecycle transactions. */
function buildInitialReferenceLogs(): LogEntry[] {
  const tx = TESTNET_CONFIG.referenceTransactions;
  const explorer = (h: string) => `https://stellar.expert/explorer/testnet/tx/${h}`;
  const refTime = 'REF';
  return [
    {
      id: 6,
      time: refTime,
      label: 'ML-DSA-65 EXIT',
      detail: 'Desk Alpha withdrew 5.00 tUSTB + XLM via CAP-87 FIPS-204 (20.48M CPU)',
      txUrl: explorer(tx.withdrawAlpha),
      tone: 'ok',
    },
    {
      id: 5,
      time: refTime,
      label: 'BN254 SETTLE_RFQ',
      detail: '12-input unlinkable Groth16 + live RedStone collar verified (56.36M CPU)',
      txUrl: explorer(tx.settleRfq),
      tone: 'ok',
    },
    {
      id: 4,
      time: refTime,
      label: 'CAP-87 QUOTES',
      detail: '2x 3,309B ML-DSA-65 quotes sealed into Depth-4 Quote Tree (12.51M CPU)',
      txUrl: explorer(tx.commitQuoteBeta),
      tone: 'ok',
    },
    {
      id: 3,
      time: refTime,
      label: 'CAP-84 DEPOSITS',
      detail: '100 XLM + 10 tUSTB routed via zero-reserve W… muxed addresses (19.40M CPU)',
      txUrl: explorer(tx.depositBeta),
      tone: 'ok',
    },
    {
      id: 2,
      time: refTime,
      label: 'BOOTSTRAP SESSION',
      detail: 'Desk Alpha + Beta ML-DSA-65 keys + Epoch #1 onboarded in 1 tx (15.79M CPU)',
      txUrl: explorer(tx.bootstrapSession),
      tone: 'ok',
    },
    {
      id: 1,
      time: refTime,
      label: 'ATOMIC DEPLOY',
      detail: `Clearinghouse ${TESTNET_CONFIG.referenceClearinghouseId.slice(0, 10)}… initialized via __constructor`,
      txUrl: explorer(tx.deploy),
      tone: 'ok',
    },
  ];
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('desk');
  const [stage, setStage] = useState<Stage>('reference');
  const [busy, setBusy] = useState(false);
  const [busyMessage, setBusyMessage] = useState('');
  const [progressPct, setProgressPct] = useState(0);
  const [runningStep, setRunningStep] = useState<1 | 2 | 3 | 4 | null>(null);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [copiedContract, setCopiedContract] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const [collar, setCollar] = useState<LiveOracleCollar | null>(null);
  const [collarLoading, setCollarLoading] = useState(false);
  const [ledger, setLedger] = useState<LedgerTelemetry | null>(null);

  const [buyerBidBps, setBuyerBidBps] = useState<number>(150);
  const [sellerAskBps, setSellerAskBps] = useState<number>(-150);
  const [orderSizeTustb, setOrderSizeTustb] = useState<number>(5);

  const [session, setSession] = useState<LiveSession | null>(null);
  const [attackResults, setAttackResults] = useState<Record<string, AttackResult>>({});
  const [telemetry, setTelemetry] = useState<TelemetryStats>({
    proveMs: referenceReceipt.telemetry.proveMs,
    mlDsaSignMs: 16,
    settleCpu: referenceReceipt.telemetry.settleCpuInstructions,
    withdrawCpu: referenceReceipt.telemetry.withdrawCpuInstructions,
    commitQuoteCpu: referenceReceipt.telemetry.commitQuoteCpuInstructions,
    depositCpu: referenceReceipt.telemetry.depositCpuInstructions,
  });

  const logIdRef = useRef(10);
  const [logs, setLogs] = useState<LogEntry[]>(() => buildInitialReferenceLogs());

  const appendLog = useCallback(
    (label: string, detail: string, tone: LogEntry['tone'] = 'info', txUrl?: string) => {
      const id = logIdRef.current++;
      setLogs((prev) => [
        { id, time: new Date().toLocaleTimeString(), label, detail, txUrl, tone },
        ...prev.slice(0, 29),
      ]);
    },
    []
  );

  const refreshOracleAndLedger = useCallback(async () => {
    setCollarLoading(true);
    try {
      const [c, l] = await Promise.all([
        fetchLiveRedStoneCollar(
          session?.clearinghouseId || TESTNET_CONFIG.referenceClearinghouseId
        ),
        fetchLatestLedgerTelemetry(),
      ]);
      setCollar(c);
      setLedger(l);
    } catch (err) {
      appendLog('ORACLE SYNC', err instanceof Error ? err.message : String(err), 'warn');
    } finally {
      setCollarLoading(false);
    }
  }, [session?.clearinghouseId, appendLog]);

  useEffect(() => {
    void refreshOracleAndLedger();
  }, [refreshOracleAndLedger]);

  // Quietly warm browser Poseidon + Groth16 circuit cache after first paint (zero block on initial load).
  useEffect(() => {
    const t = window.setTimeout(() => {
      warmCircuitArtifacts();
      void createBrowserPoseidonOps().catch(() => {});
    }, 1500);
    return () => window.clearTimeout(t);
  }, []);

  // Live elapsed timer during real Stellar Testnet L1 execution so progress never looks stalled.
  useEffect(() => {
    if (!busy) {
      setElapsedSec(0);
      return;
    }
    const started = performance.now();
    const id = window.setInterval(() => {
      setElapsedSec((performance.now() - started) / 1000);
    }, 100);
    return () => window.clearInterval(id);
  }, [busy]);

  const derivedPricing = useMemo(() => {
    const fair = collar?.fairPrice ?? BigInt(referenceReceipt.oracleSnapshot.fairXlmPerTustb7Dec);
    const buyerLimitPrice = (fair * BigInt(10000 + buyerBidBps)) / 10000n;
    const sellerLimitPrice = (fair * BigInt(10000 + sellerAskBps)) / 10000n;
    const execPrice = (buyerLimitPrice + sellerLimitPrice) / 2n;
    const proofMinPrice = (fair * 9650n) / 10000n;
    const proofMaxPrice = (fair * 10350n) / 10000n;
    const fillSize = BigInt(Math.round(orderSizeTustb * 100)) * 100_000n;
    const rawProd = fillSize * execPrice;
    const notional = rawProd / PRICE_SCALE;
    const notionalRem = rawProd % PRICE_SCALE;
    const validMatch =
      buyerLimitPrice >= sellerLimitPrice &&
      execPrice >= proofMinPrice &&
      execPrice <= proofMaxPrice &&
      notional <= 1_000_000_000n &&
      fillSize <= 100_000_000n;
    return {
      fair,
      buyerLimitPrice,
      sellerLimitPrice,
      execPrice,
      proofMinPrice,
      proofMaxPrice,
      fillSize,
      notional,
      notionalRem,
      validMatch,
    };
  }, [collar?.fairPrice, buyerBidBps, sellerAskBps, orderSizeTustb]);

  // ===========================================================================
  // COMPOSABLE STEP 1: PARALLEL LAUNCH + SINGLE-TX BOOTSTRAP + CAP-84 DEPOSITS
  // ===========================================================================
  const executeStep1Launch = async (
    scaleMax = 100,
    fetchCollarAfter = true
  ): Promise<LiveSession> => {
    const pct = (p: number) => setProgressPct(Math.round((p / 100) * scaleMax));

    pct(8);
    setBusyMessage('Wave 1/4 · Funding Desk Alpha & Beta via Stellar Testnet Friendbot (~5s)…');
    warmCircuitArtifacts();
    const adminKp = Keypair.random();
    const betaKp = Keypair.random();
    const exitKp = Keypair.random();
    // Kick off Poseidon/ZK chunk + exit Friendbot in background so Wave 1-4 never stall on vendor-zk.
    const opsPromise = createBrowserPoseidonOps();
    opsPromise.catch(() => {});
    const exitFundingPromise = fundViaFriendbot(exitKp.publicKey());
    exitFundingPromise.catch(() => {});
    const [vkJson] = await Promise.all([
      loadVerificationKey(),
      fundViaFriendbot(adminKp.publicKey()),
      fundViaFriendbot(betaKp.publicKey()),
    ]);

    pct(28);
    setBusyMessage('Wave 2/4 · Deploying isolated Clearinghouse (__constructor) & minting tUSTB…');
    const { kp: alphaPq, keygenMs: kgA } = generateMlDsa65Keypair();
    const { kp: betaPq, keygenMs: kgB } = generateMlDsa65Keypair();
    const [deployed, mintRes] = await Promise.all([
      deployFreshClearinghouseAtomic(adminKp, vkJson),
      invokeContractSend(betaKp, TESTNET_CONFIG.tustbTokenId, 'faucet_mint', [
        Address.fromString(betaKp.publicKey()).toScVal(),
        nativeToScVal(500_000_000n, { type: 'i128' }),
      ]),
    ]);
    appendLog(
      'ATOMIC DEPLOY + MINT',
      `${deployed.contractId.slice(0, 10)}… + 2x ML-DSA-65 (${kgA + kgB}ms)`,
      'ok',
      deployed.explorerUrl
    );

    pct(52);
    setBusyMessage('Wave 3/4 · Onboarding Desk Alpha & Beta + Epoch #1 in 1 tx (bootstrap_session)…');
    const alphaDeskId = 1001n;
    const betaDeskId = 2002n;
    const epochId = 1n;
    const deadlineTs = BigInt(Math.floor(Date.now() / 1000) + 86_400);

    const bootRes = await invokeContractSend(adminKp, deployed.contractId, 'bootstrap_session', [
      encodeDeskOnboardingVec([
        { deskId: alphaDeskId, mlDsaPk: alphaPq.publicKey },
        { deskId: betaDeskId, mlDsaPk: betaPq.publicKey },
      ]),
      nativeToScVal(epochId, { type: 'u64' }),
      nativeToScVal(deadlineTs, { type: 'u64' }),
    ]);
    appendLog(
      'BOOTSTRAP SESSION',
      `2 desks + Epoch #1 onboarded in 1 tx (${(bootRes.metrics.instructions / 1e6).toFixed(1)}M CPU)`,
      'ok',
      bootRes.explorerUrl
    );

    pct(74);
    setBusyMessage('Wave 4/4 · Routing 100 XLM + 10 tUSTB via CAP-84 W… muxed addresses…');
    const alphaW = encodeMuxedContractAddress(deployed.contractId, alphaDeskId);
    const betaW = encodeMuxedContractAddress(deployed.contractId, betaDeskId);
    const alphaOldQuote = 1_000_000_000n;
    const betaOldBase = 100_000_000n;
    const alphaOldSalt = randomFieldSalt();
    const betaOldSalt = randomFieldSalt();

    // Sequential Merkle insertions respect Soroban's deterministic storage footprint on BalRootHistory.
    const depAlpha = await invokeContractSend(adminKp, deployed.contractId, 'deposit_margin', [
      Address.fromString(adminKp.publicKey()).toScVal(),
      alphaW.scVal,
      nativeToScVal(false, { type: 'bool' }),
      nativeToScVal(alphaOldQuote, { type: 'i128' }),
      nativeToScVal(alphaOldSalt, { type: 'u256' }),
    ]);
    pct(88);
    const depBeta = await invokeContractSend(betaKp, deployed.contractId, 'deposit_margin', [
      Address.fromString(betaKp.publicKey()).toScVal(),
      betaW.scVal,
      nativeToScVal(true, { type: 'bool' }),
      nativeToScVal(betaOldBase, { type: 'i128' }),
      nativeToScVal(betaOldSalt, { type: 'u256' }),
    ]);

    const ops = await opsPromise;
    const aspTree = new PoseidonMerkleTree(ASP_TREE_DEPTH, ops.hash2);
    const alphaAspIdx = aspTree.insert(ops.aspLeaf(alphaDeskId, alphaPq.pkHash)).index;
    const betaAspIdx = aspTree.insert(ops.aspLeaf(betaDeskId, betaPq.pkHash)).index;
    const alphaOldNote = ops.noteCommitment(alphaDeskId, alphaOldQuote, 0n, alphaOldSalt);
    const betaOldNote = ops.noteCommitment(betaDeskId, 0n, betaOldBase, betaOldSalt);
    const balTree = new PoseidonMerkleTree(BAL_TREE_DEPTH, ops.hash2);
    const quoteTree = new PoseidonMerkleTree(QUOTE_TREE_DEPTH, ops.hash2);
    const alphaBalIdx = balTree.insert(alphaOldNote).index;
    const betaBalIdx = balTree.insert(betaOldNote).index;

    appendLog(
      'CAP-84 W… DEPOSITS',
      `100 XLM & 10 tUSTB shielded (${(depAlpha.metrics.instructions / 1e6).toFixed(1)}M CPU)`,
      'ok',
      depBeta.explorerUrl
    );

    if (fetchCollarAfter) {
      const freshCollar = await fetchLiveRedStoneCollar(deployed.contractId);
      setCollar(freshCollar);
    }
    setTelemetry((prev) => ({
      ...prev,
      depositCpu: depAlpha.metrics.instructions,
      commitQuoteCpu: null,
      settleCpu: null,
      withdrawCpu: null,
      proveMs: null,
    }));

    const nextSession: LiveSession = {
      adminKp,
      betaKp,
      exitKp,
      exitFundingPromise,
      clearinghouseId: deployed.contractId,
      ops,
      aspTree,
      quoteTree,
      balTree,
      epochId,
      alphaDeskId,
      betaDeskId,
      alphaPq,
      betaPq,
      alphaAspIdx,
      betaAspIdx,
      alphaBalIdx,
      betaBalIdx,
      alphaMuxedW: alphaW.wStr,
      betaMuxedW: betaW.wStr,
      alphaOldQuote,
      betaOldBase,
      alphaOldSalt,
      betaOldSalt,
      alphaOldNote,
      betaOldNote,
      txHashes: {
        deploy: deployed.hash,
        faucetMint: mintRes.hash,
        bootstrapSession: bootRes.hash,
        depositAlpha: depAlpha.hash,
        depositBeta: depBeta.hash,
      },
    };
    setSession(nextSession);
    setStage('funded');
    pct(100);
    return nextSession;
  };

  // ===========================================================================
  // COMPOSABLE STEP 2: SIGN & SEAL UNLINKABLE ML-DSA-65 QUOTES (CAP-87)
  // ===========================================================================
  const executeStep2CommitQuotes = async (
    cur: LiveSession,
    pctStart = 15,
    pctEnd = 100
  ): Promise<LiveSession> => {
    setProgressPct(pctStart);
    setBusyMessage('Signing 3,309B NIST ML-DSA-65 quotes against live RedStone collar…');
    const liveCollar = await fetchLiveRedStoneCollar(cur.clearinghouseId);
    setCollar(liveCollar);

    const fair = liveCollar.fairPrice;
    const buyerLimitPrice = (fair * BigInt(10000 + buyerBidBps)) / 10000n;
    const sellerLimitPrice = (fair * BigInt(10000 + sellerAskBps)) / 10000n;
    const execPrice = (buyerLimitPrice + sellerLimitPrice) / 2n;
    const proofMinPrice = (fair * 9650n) / 10000n;
    const proofMaxPrice = (fair * 10350n) / 10000n;
    const fillSize = BigInt(Math.round(orderSizeTustb * 100)) * 100_000n;
    const rawProd = fillSize * execPrice;
    const notional = rawProd / PRICE_SCALE;
    const notionalRem = rawProd % PRICE_SCALE;

    if (buyerLimitPrice < sellerLimitPrice) {
      throw new Error('Bid is below Ask — adjust limits so Desk Alpha and Desk Beta cross.');
    }
    if (notional > cur.alphaOldQuote || fillSize > cur.betaOldBase) {
      throw new Error('Lot size exceeds deposited margin — lower Treasury Lot Size.');
    }

    const buyerQuoteSalt = randomFieldSalt();
    const sellerQuoteSalt = randomFieldSalt();
    const buyerQuoteBody = cur.ops.quoteBodyCommitment(
      0n,
      buyerLimitPrice,
      fillSize,
      buyerQuoteSalt,
      cur.epochId
    );
    const sellerQuoteBody = cur.ops.quoteBodyCommitment(
      1n,
      sellerLimitPrice,
      fillSize,
      sellerQuoteSalt,
      cur.epochId
    );
    const buyerQuoteComm = cur.ops.boundQuoteCommitment(cur.alphaDeskId, buyerQuoteBody);
    const sellerQuoteComm = cur.ops.boundQuoteCommitment(cur.betaDeskId, sellerQuoteBody);

    const bMsg = buildCommitQuoteMessage(
      NETWORK_ID,
      cur.clearinghouseId,
      cur.epochId,
      cur.alphaDeskId,
      buyerQuoteBody
    );
    const sMsg = buildCommitQuoteMessage(
      NETWORK_ID,
      cur.clearinghouseId,
      cur.epochId,
      cur.betaDeskId,
      sellerQuoteBody
    );
    const { signature: bSig, signMs: msA } = signMlDsa65(bMsg, cur.alphaPq.secretKey, CTX_QUOTE);
    const { signature: sSig, signMs: msB } = signMlDsa65(sMsg, cur.betaPq.secretKey, CTX_QUOTE);

    setProgressPct(Math.round((pctStart + pctEnd) / 2));
    setBusyMessage('Verifying CAP-87 ML-DSA-65 quotes into Depth-4 Unlinkable Quote Tree…');
    const commitA = await invokeContractSend(cur.adminKp, cur.clearinghouseId, 'commit_quote', [
      nativeToScVal(cur.epochId, { type: 'u64' }),
      nativeToScVal(cur.alphaDeskId, { type: 'u64' }),
      nativeToScVal(buyerQuoteBody, { type: 'u256' }),
      xdr.ScVal.scvBytes(Buffer.from(bSig)),
    ]);
    const commitB = await invokeContractSend(cur.betaKp, cur.clearinghouseId, 'commit_quote', [
      nativeToScVal(cur.epochId, { type: 'u64' }),
      nativeToScVal(cur.betaDeskId, { type: 'u64' }),
      nativeToScVal(sellerQuoteBody, { type: 'u256' }),
      xdr.ScVal.scvBytes(Buffer.from(sSig)),
    ]);

    const buyerQuoteIdx = cur.quoteTree.insert(buyerQuoteComm).index;
    const sellerQuoteIdx = cur.quoteTree.insert(sellerQuoteComm).index;
    const quoteRoot = cur.quoteTree.root();
    const buyerQuoteNullifier = cur.ops.quoteNullifier(buyerQuoteComm, buyerQuoteSalt);
    const sellerQuoteNullifier = cur.ops.quoteNullifier(sellerQuoteComm, sellerQuoteSalt);

    appendLog(
      'CAP-87 QUOTES SEALED',
      `2x ML-DSA-65 signed (${msA + msB}ms) · Quote Tree (${(
        commitA.metrics.instructions / 1e6
      ).toFixed(1)}M CPU)`,
      'ok',
      commitB.explorerUrl
    );

    setTelemetry((prev) => ({
      ...prev,
      mlDsaSignMs: Math.round((msA + msB) / 2),
      commitQuoteCpu: commitA.metrics.instructions,
    }));

    const nextSession: LiveSession = {
      ...cur,
      txHashes: {
        ...cur.txHashes,
        commitQuoteAlpha: commitA.hash,
        commitQuoteBeta: commitB.hash,
      },
      quoted: {
        buyerLimitPrice,
        sellerLimitPrice,
        execPrice,
        fillSize,
        notional,
        notionalRem,
        proofMinPrice,
        proofMaxPrice,
        buyerQuoteSalt,
        sellerQuoteSalt,
        buyerQuoteBody,
        sellerQuoteBody,
        buyerQuoteComm,
        sellerQuoteComm,
        buyerQuoteIdx,
        sellerQuoteIdx,
        quoteRoot,
        buyerQuoteNullifier,
        sellerQuoteNullifier,
        oracleSnapshot: liveCollar,
      },
    };
    setSession(nextSession);
    setStage('quoted');
    setProgressPct(pctEnd);
    return nextSession;
  };

  // ===========================================================================
  // COMPOSABLE STEP 3: PROVE 12-INPUT BN254 GROTH16 & SETTLE ATOMICALLY
  // ===========================================================================
  const executeStep3ProveAndSettle = async (
    cur: LiveSession,
    pctStart = 15,
    pctEnd = 100
  ): Promise<LiveSession> => {
    const q = cur.quoted;
    if (!q) throw new Error('Commit quotes before settling.');

    setProgressPct(pctStart);
    setBusyMessage('Proving 15,906-constraint unlinkable BN254 Groth16 circuit in browser…');

    const alphaNewSalt = cur.ops.deriveNextNoteSalt(cur.alphaOldSalt, q.buyerQuoteSalt);
    const betaNewSalt = cur.ops.deriveNextNoteSalt(cur.betaOldSalt, q.sellerQuoteSalt);
    const buyerNullifier = cur.ops.noteNullifier(cur.alphaDeskId, cur.alphaOldSalt, cur.alphaOldNote);
    const sellerNullifier = cur.ops.noteNullifier(cur.betaDeskId, cur.betaOldSalt, cur.betaOldNote);

    const buyerNewQuote = cur.alphaOldQuote - q.notional;
    const buyerNewBase = q.fillSize;
    const sellerNewQuote = q.notional;
    const sellerNewBase = cur.betaOldBase - q.fillSize;

    const newBuyerNote = cur.ops.noteCommitment(
      cur.alphaDeskId,
      buyerNewQuote,
      buyerNewBase,
      alphaNewSalt
    );
    const newSellerNote = cur.ops.noteCommitment(
      cur.betaDeskId,
      sellerNewQuote,
      sellerNewBase,
      betaNewSalt
    );

    const bAspProof = cur.aspTree.proof(cur.alphaAspIdx);
    const sAspProof = cur.aspTree.proof(cur.betaAspIdx);
    const bBalProof = cur.balTree.proof(cur.alphaBalIdx);
    const sBalProof = cur.balTree.proof(cur.betaBalIdx);
    const bQProof = cur.quoteTree.proof(q.buyerQuoteIdx);
    const sQProof = cur.quoteTree.proof(q.sellerQuoteIdx);
    const oldBalRoot = cur.balTree.root();
    const aspRoot = cur.aspTree.root();

    const toStr = (v: bigint | number) => BigInt(v).toString();
    const circuitInput: Record<string, string | string[]> = {
      old_bal_root: toStr(oldBalRoot),
      asp_root: toStr(aspRoot),
      quote_root: toStr(q.quoteRoot),
      epoch_id: toStr(cur.epochId),
      buyer_quote_nullifier: toStr(q.buyerQuoteNullifier),
      seller_quote_nullifier: toStr(q.sellerQuoteNullifier),
      oracle_min_price: toStr(q.proofMinPrice),
      oracle_max_price: toStr(q.proofMaxPrice),
      buyer_nullifier: toStr(buyerNullifier),
      seller_nullifier: toStr(sellerNullifier),
      new_buyer_note: toStr(newBuyerNote),
      new_seller_note: toStr(newSellerNote),

      buyer_desk_id: toStr(cur.alphaDeskId),
      buyer_pk_hash: toStr(cur.alphaPq.pkHash),
      buyer_limit_price: toStr(q.buyerLimitPrice),
      buyer_size: toStr(q.fillSize),
      buyer_quote_salt: toStr(q.buyerQuoteSalt),
      buyer_old_quote_bal: toStr(cur.alphaOldQuote),
      buyer_old_base_bal: '0',
      buyer_old_note_salt: toStr(cur.alphaOldSalt),
      buyer_bal_path: bBalProof.pathElements.map(toStr),
      buyer_bal_indices: bBalProof.pathIndices.map((x) => x.toString()),
      buyer_asp_path: bAspProof.pathElements.map(toStr),
      buyer_asp_indices: bAspProof.pathIndices.map((x) => x.toString()),
      buyer_quote_path: bQProof.pathElements.map(toStr),
      buyer_quote_indices: bQProof.pathIndices.map((x) => x.toString()),

      seller_desk_id: toStr(cur.betaDeskId),
      seller_pk_hash: toStr(cur.betaPq.pkHash),
      seller_limit_price: toStr(q.sellerLimitPrice),
      seller_size: toStr(q.fillSize),
      seller_quote_salt: toStr(q.sellerQuoteSalt),
      seller_old_quote_bal: '0',
      seller_old_base_bal: toStr(cur.betaOldBase),
      seller_old_note_salt: toStr(cur.betaOldSalt),
      seller_bal_path: sBalProof.pathElements.map(toStr),
      seller_bal_indices: sBalProof.pathIndices.map((x) => x.toString()),
      seller_asp_path: sAspProof.pathElements.map(toStr),
      seller_asp_indices: sAspProof.pathIndices.map((x) => x.toString()),
      seller_quote_path: sQProof.pathElements.map(toStr),
      seller_quote_indices: sQProof.pathIndices.map((x) => x.toString()),

      exec_price: toStr(q.execPrice),
      fill_size: toStr(q.fillSize),
      notional: toStr(q.notional),
      notional_rem: toStr(q.notionalRem),
    };

    const { proof, publicSignals, proveMs, verifiedOffchain } =
      await generateSettlementProof(circuitInput);
    if (!verifiedOffchain) throw new Error('Off-chain BN254 Groth16 check failed.');

    const pubInputs: SettlementPublicInputsPayload = {
      old_bal_root: oldBalRoot,
      asp_root: aspRoot,
      quote_root: q.quoteRoot,
      epoch_id: cur.epochId,
      buyer_quote_nullifier: q.buyerQuoteNullifier,
      seller_quote_nullifier: q.sellerQuoteNullifier,
      proof_min_price: q.proofMinPrice,
      proof_max_price: q.proofMaxPrice,
      buyer_nullifier: buyerNullifier,
      seller_nullifier: sellerNullifier,
      new_buyer_note: newBuyerNote,
      new_seller_note: newSellerNote,
    };

    setProgressPct(Math.round((pctStart + pctEnd) / 2));
    setBusyMessage('Verifying BN254 pairing + RedStone collar + CAP-75 Poseidon on Stellar…');
    const settleRes = await invokeContractSend(cur.adminKp, cur.clearinghouseId, 'settle_rfq', [
      encodeProofScVal(proof),
      encodeSettlementPublicInputsScVal(pubInputs),
    ]);

    const newBuyerIdx = cur.balTree.insert(newBuyerNote).index;
    const newSellerIdx = cur.balTree.insert(newSellerNote).index;
    const newBalRoot = cur.balTree.root();

    appendLog(
      'BN254 SETTLED ON-CHAIN',
      `Proved in ${proveMs}ms · Verified in ${(settleRes.metrics.instructions / 1e6).toFixed(1)}M CPU`,
      'ok',
      settleRes.explorerUrl
    );

    setTelemetry((prev) => ({
      ...prev,
      proveMs,
      settleCpu: settleRes.metrics.instructions,
    }));

    const nextSession: LiveSession = {
      ...cur,
      txHashes: { ...cur.txHashes, settleRfq: settleRes.hash },
      settled: {
        proof,
        publicSignals,
        pubInputs,
        alphaNewSalt,
        betaNewSalt,
        buyerNewQuote,
        buyerNewBase,
        sellerNewQuote,
        sellerNewBase,
        newBuyerIdx,
        newSellerIdx,
        newBalRoot,
        txHash: settleRes.hash,
        explorerUrl: settleRes.explorerUrl,
      },
    };
    setSession(nextSession);
    setStage('settled');
    setProgressPct(pctEnd);
    return nextSession;
  };

  // ===========================================================================
  // COMPOSABLE STEP 4: POST-QUANTUM ML-DSA-65 EXIT
  // ===========================================================================
  const executeStep4Withdraw = async (
    cur: LiveSession,
    pctStart = 20,
    pctEnd = 100
  ): Promise<LiveSession> => {
    const s = cur.settled;
    if (!s) throw new Error('Settle trade before withdrawing.');

    setProgressPct(pctStart);
    setBusyMessage('Signing CAP-87 ML-DSA-65 post-quantum withdrawal…');
    await cur.exitFundingPromise;
    const exitKp = cur.exitKp;

    const wProof = cur.balTree.proof(s.newBuyerIdx);
    const wMsg = buildWithdrawMessage(
      NETWORK_ID,
      cur.clearinghouseId,
      exitKp.publicKey(),
      cur.alphaDeskId,
      s.buyerNewQuote,
      s.buyerNewBase,
      s.alphaNewSalt
    );
    const { signature: wSig, signMs } = signMlDsa65(wMsg, cur.alphaPq.secretKey, CTX_WITHDRAW);

    setProgressPct(Math.round((pctStart + pctEnd) / 2));
    setBusyMessage('Verifying ML-DSA-65 + Merkle proof & releasing tUSTB on-chain…');
    const withdrawRes = await invokeContractSend(
      cur.adminKp,
      cur.clearinghouseId,
      'withdraw_margin',
      [
        Address.fromString(exitKp.publicKey()).toScVal(),
        nativeToScVal(cur.alphaDeskId, { type: 'u64' }),
        nativeToScVal(s.buyerNewQuote, { type: 'i128' }),
        nativeToScVal(s.buyerNewBase, { type: 'i128' }),
        nativeToScVal(s.alphaNewSalt, { type: 'u256' }),
        xdr.ScVal.scvVec(wProof.pathElements.map((x) => nativeToScVal(x, { type: 'u256' }))),
        xdr.ScVal.scvVec(wProof.pathIndices.map((x) => nativeToScVal(x, { type: 'u32' }))),
        xdr.ScVal.scvBytes(Buffer.from(wSig)),
      ]
    );

    const deliveredTustb = BigInt(
      await simulateContractRead<bigint>(
        TESTNET_CONFIG.tustbTokenId,
        'balance',
        [Address.fromString(exitKp.publicKey()).toScVal()],
        cur.adminKp.publicKey()
      )
    );

    appendLog(
      'ML-DSA-65 EXIT COMPLETE',
      `Delivered ${formatFixed7(deliveredTustb, 2)} tUSTB + ${formatFixed7(
        s.buyerNewQuote,
        2
      )} XLM (${signMs}ms sign)`,
      'ok',
      withdrawRes.explorerUrl
    );

    setTelemetry((prev) => ({
      ...prev,
      withdrawCpu: withdrawRes.metrics.instructions,
    }));

    const nextSession: LiveSession = {
      ...cur,
      txHashes: { ...cur.txHashes, withdrawAlpha: withdrawRes.hash },
      withdrawn: {
        destPubKey: exitKp.publicKey(),
        txHash: withdrawRes.hash,
        explorerUrl: withdrawRes.explorerUrl,
        deliveredTustb,
      },
    };
    setSession(nextSession);
    setStage('withdrawn');
    setProgressPct(pctEnd);
    return nextSession;
  };

  // ===========================================================================
  // USER ACTIONS: 1-CLICK FULL DEMO vs STEP-BY-STEP
  // ===========================================================================
  const handleRunFullDemo = async () => {
    setActiveTab('desk');
    setBusy(true);
    setErrorBanner(null);
    setStage('launching');
    setAttackResults({});
    try {
      setRunningStep(1);
      const s1 = await executeStep1Launch(45, false);
      setRunningStep(2);
      const s2 = await executeStep2CommitQuotes(s1, 48, 68);
      setRunningStep(3);
      const s3 = await executeStep3ProveAndSettle(s2, 70, 88);
      setRunningStep(4);
      await executeStep4Withdraw(s3, 90, 100);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorBanner(msg);
      appendLog('DEMO ERROR', msg, 'err');
      if (!session) setStage('reference');
    } finally {
      setBusy(false);
      setRunningStep(null);
      setBusyMessage('');
      setProgressPct(0);
    }
  };

  const handleStepByStepLaunch = async () => {
    setActiveTab('desk');
    setBusy(true);
    setRunningStep(1);
    setErrorBanner(null);
    setStage('launching');
    setAttackResults({});
    try {
      await executeStep1Launch(100);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorBanner(msg);
      appendLog('LAUNCH ERROR', msg, 'err');
      setStage('reference');
    } finally {
      setBusy(false);
      setRunningStep(null);
      setBusyMessage('');
      setProgressPct(0);
    }
  };

  const handleManualStep2 = async () => {
    if (!session) return;
    setBusy(true);
    setRunningStep(2);
    setErrorBanner(null);
    try {
      await executeStep2CommitQuotes(session);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorBanner(msg);
      appendLog('QUOTE ERROR', msg, 'err');
    } finally {
      setBusy(false);
      setRunningStep(null);
      setBusyMessage('');
      setProgressPct(0);
    }
  };

  const handleManualStep3 = async () => {
    if (!session) return;
    setBusy(true);
    setRunningStep(3);
    setErrorBanner(null);
    try {
      await executeStep3ProveAndSettle(session);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorBanner(msg);
      appendLog('SETTLE ERROR', msg, 'err');
    } finally {
      setBusy(false);
      setRunningStep(null);
      setBusyMessage('');
      setProgressPct(0);
    }
  };

  const handleManualStep4 = async () => {
    if (!session) return;
    setBusy(true);
    setRunningStep(4);
    setErrorBanner(null);
    try {
      await executeStep4Withdraw(session);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorBanner(msg);
      appendLog('WITHDRAW ERROR', msg, 'err');
    } finally {
      setBusy(false);
      setRunningStep(null);
      setBusyMessage('');
      setProgressPct(0);
    }
  };

  const handleResetToReference = () => {
    setSession(null);
    setStage('reference');
    setAttackResults({});
    setErrorBanner(null);
    setTelemetry({
      proveMs: referenceReceipt.telemetry.proveMs,
      mlDsaSignMs: 16,
      settleCpu: referenceReceipt.telemetry.settleCpuInstructions,
      withdrawCpu: referenceReceipt.telemetry.withdrawCpuInstructions,
      commitQuoteCpu: referenceReceipt.telemetry.commitQuoteCpuInstructions,
      depositCpu: referenceReceipt.telemetry.depositCpuInstructions,
    });
  };

  // ===========================================================================
  // LIVE SOROBAN VM ATTACK TESTS (WORKS INSTANTLY ON REFERENCE OR LIVE SESSION!)
  // ===========================================================================
  const handleRunAttack = async (attackId: 'insolvency' | 'oracle' | 'mldsa' | 'replay') => {
    setAttackResults((prev) => ({ ...prev, [attackId]: { id: attackId, status: 'running' } }));

    const t0 = performance.now();
    const targetContractId = session?.clearinghouseId || TESTNET_CONFIG.referenceClearinghouseId;
    const signerPub = session?.adminKp.publicKey() || null;

    try {
      if (attackId === 'mldsa') {
        const epochId = session?.epochId ?? BigInt(referenceReceipt.epochId);
        const deskId = session?.alphaDeskId ?? BigInt(referenceReceipt.deskAlpha.deskId);
        const qBody = randomFieldSalt();
        const msg = buildCommitQuoteMessage(NETWORK_ID, targetContractId, epochId, deskId, qBody);
        const secretKey = session?.alphaPq.secretKey ?? generateMlDsa65Keypair().kp.secretKey;
        const { signature } = signMlDsa65(msg, secretKey, CTX_QUOTE);
        const forged = new Uint8Array(signature);
        forged[123] ^= 0x01;

        const res = await simulateExpectOnChainRejection(
          signerPub,
          targetContractId,
          'commit_quote',
          [
            nativeToScVal(epochId, { type: 'u64' }),
            nativeToScVal(deskId, { type: 'u64' }),
            nativeToScVal(qBody, { type: 'u256' }),
            xdr.ScVal.scvBytes(Buffer.from(forged)),
          ]
        );
        const elapsedMs = Math.round(performance.now() - t0);
        const summary = summarizeSorobanError(res.error);
        setAttackResults((prev) => ({
          ...prev,
          [attackId]: {
            id: attackId,
            status: res.rejected ? 'rejected' : 'error',
            rawError: summary,
            elapsedMs,
          },
        }));
        appendLog('ATTACK · ML-DSA-65', `${summary} (${elapsedMs}ms)`, 'warn');
        return;
      }

      if (attackId === 'replay') {
        let proof: Groth16ProofJson;
        let pubInputs: SettlementPublicInputsPayload;
        if (session?.settled) {
          proof = session.settled.proof;
          pubInputs = session.settled.pubInputs;
        } else if (!session) {
          const ps = referenceReceipt.publicSignals;
          proof = referenceReceipt.proof as Groth16ProofJson;
          pubInputs = {
            old_bal_root: BigInt(ps[0]),
            asp_root: BigInt(ps[1]),
            quote_root: BigInt(ps[2]),
            epoch_id: BigInt(ps[3]),
            buyer_quote_nullifier: BigInt(ps[4]),
            seller_quote_nullifier: BigInt(ps[5]),
            proof_min_price: BigInt(ps[6]),
            proof_max_price: BigInt(ps[7]),
            buyer_nullifier: BigInt(ps[8]),
            seller_nullifier: BigInt(ps[9]),
            new_buyer_note: BigInt(ps[10]),
            new_seller_note: BigInt(ps[11]),
          };
        } else {
          throw new Error('Complete Step 3 settlement first to test replay on this session.');
        }

        const res = await simulateExpectOnChainRejection(signerPub, targetContractId, 'settle_rfq', [
          encodeProofScVal(proof),
          encodeSettlementPublicInputsScVal(pubInputs),
        ]);
        const elapsedMs = Math.round(performance.now() - t0);
        const summary = summarizeSorobanError(res.error);
        setAttackResults((prev) => ({
          ...prev,
          [attackId]: {
            id: attackId,
            status: res.rejected ? 'rejected' : 'error',
            rawError: summary,
            elapsedMs,
          },
        }));
        appendLog('ATTACK · REPLAY', `${summary} (${elapsedMs}ms)`, 'warn');
        return;
      }

      // Attacks 1 (#29 BN254) & 2 (#28 RedStone Collar): use valid roots + live collar + fresh unspent nullifiers.
      const liveCollar = collar ?? (await fetchLiveRedStoneCollar(targetContractId));
      const validProofMin = (liveCollar.fairPrice * 9650n) / 10000n;
      const validProofMax = (liveCollar.fairPrice * 10350n) / 10000n;

      const baseProof: Groth16ProofJson =
        session?.settled?.proof ?? (referenceReceipt.proof as Groth16ProofJson);

      const oldBalRoot = session
        ? session.settled?.pubInputs.old_bal_root ?? session.balTree.root()
        : BigInt(referenceReceipt.publicSignals[0]);
      const aspRoot = session ? session.aspTree.root() : BigInt(referenceReceipt.publicSignals[1]);
      const quoteRoot = session
        ? session.quoted?.quoteRoot ?? session.quoteTree.root()
        : BigInt(referenceReceipt.publicSignals[2]);
      const epochId = session ? session.epochId : BigInt(referenceReceipt.epochId);

      const freshUnspentPub: SettlementPublicInputsPayload = {
        old_bal_root: oldBalRoot,
        asp_root: aspRoot,
        quote_root: quoteRoot,
        epoch_id: epochId,
        buyer_quote_nullifier: randomFieldSalt(),
        seller_quote_nullifier: randomFieldSalt(),
        proof_min_price: validProofMin,
        proof_max_price:
          attackId === 'oracle' ? (liveCollar.maxPrice * 110n) / 100n : validProofMax,
        buyer_nullifier: randomFieldSalt(),
        seller_nullifier: randomFieldSalt(),
        new_buyer_note: randomFieldSalt(),
        new_seller_note: randomFieldSalt(),
      };

      const res = await simulateExpectOnChainRejection(signerPub, targetContractId, 'settle_rfq', [
        encodeProofScVal(baseProof),
        encodeSettlementPublicInputsScVal(freshUnspentPub),
      ]);
      const elapsedMs = Math.round(performance.now() - t0);
      const summary = summarizeSorobanError(res.error);
      setAttackResults((prev) => ({
        ...prev,
        [attackId]: {
          id: attackId,
          status: res.rejected ? 'rejected' : 'error',
          rawError: summary,
          elapsedMs,
        },
      }));
      appendLog(
        attackId === 'oracle' ? 'ATTACK · COLLAR' : 'ATTACK · BN254',
        `${summary} (${elapsedMs}ms)`,
        'warn'
      );
    } catch (err) {
      setAttackResults((prev) => ({
        ...prev,
        [attackId]: {
          id: attackId,
          status: 'error',
          rawError: err instanceof Error ? err.message : String(err),
        },
      }));
    }
  };

  const handleRunAllAttacks = async () => {
    const ids: ('insolvency' | 'oracle' | 'mldsa' | 'replay')[] =
      !session || session.settled
        ? ['insolvency', 'oracle', 'mldsa', 'replay']
        : ['insolvency', 'oracle', 'mldsa'];
    await Promise.all(ids.map((id) => handleRunAttack(id)));
  };

  // ===========================================================================
  // EXPORT AUDIT RECEIPT JSON (`npm run verify -- <file>.json`)
  // ===========================================================================
  const handleDownloadReceipt = () => {
    const payload =
      session && session.settled && session.quoted
        ? {
            schema: 'veil30-settlement-receipt-v2',
            generatedAt: new Date().toISOString(),
            network: 'testnet',
            rpcUrl: TESTNET_CONFIG.rpcUrl,
            clearinghouseId: session.clearinghouseId,
            tustbTokenId: TESTNET_CONFIG.tustbTokenId,
            xlmSacId: TESTNET_CONFIG.xlmSacId,
            redstoneOracleId: TESTNET_CONFIG.redstoneOracleId,
            epochId: session.epochId.toString(),
            postSettleBalRoot: session.settled.newBalRoot.toString(),
            deskAlpha: {
              deskId: session.alphaDeskId.toString(),
              muxedDepositAddress: session.alphaMuxedW,
              mlDsa65PublicKeyBytes: session.alphaPq.publicKey.length,
              pkHash: session.alphaPq.pkHash.toString(),
              withdrawDestination: session.withdrawn?.destPubKey ?? null,
            },
            deskBeta: {
              deskId: session.betaDeskId.toString(),
              muxedDepositAddress: session.betaMuxedW,
              mlDsa65PublicKeyBytes: session.betaPq.publicKey.length,
              pkHash: session.betaPq.pkHash.toString(),
            },
            oracleSnapshot: {
              feedId: 'XLM',
              rawUsd8Dec: session.quoted.oracleSnapshot.rawUsd8Dec.toString(),
              fairXlmPerTustb7Dec: session.quoted.oracleSnapshot.fairPrice.toString(),
              liveCollarMin7Dec: session.quoted.oracleSnapshot.minPrice.toString(),
              liveCollarMax7Dec: session.quoted.oracleSnapshot.maxPrice.toString(),
              proofCollarMin7Dec: session.quoted.proofMinPrice.toString(),
              proofCollarMax7Dec: session.quoted.proofMaxPrice.toString(),
            },
            proof: session.settled.proof,
            publicSignals: session.settled.publicSignals,
            transactions: session.txHashes,
            telemetry,
          }
        : referenceReceipt;

    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = session?.settled
      ? `veil30-live-receipt-${session.clearinghouseId.slice(0, 8)}.json`
      : 'veil30-reference-receipt.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  // ===========================================================================
  // DERIVED DUAL LEDGER VIEWS
  // ===========================================================================
  const publicView: PublicSettlementView = useMemo(() => {
    if (session) {
      return {
        settled: Boolean(session.settled),
        txHash: session.settled?.txHash,
        explorerUrl: session.settled?.explorerUrl,
        epochId: session.epochId.toString(),
        aspRoot: session.aspTree.root().toString(),
        buyerNullifier: session.settled?.pubInputs.buyer_nullifier.toString(),
        sellerNullifier: session.settled?.pubInputs.seller_nullifier.toString(),
        newBuyerNote: session.settled?.pubInputs.new_buyer_note.toString(),
        newSellerNote: session.settled?.pubInputs.new_seller_note.toString(),
        newBalRoot: (session.settled?.newBalRoot ?? session.balTree.root()).toString(),
        proofMinPrice: session.quoted?.proofMinPrice ?? derivedPricing.proofMinPrice,
        proofMaxPrice: session.quoted?.proofMaxPrice ?? derivedPricing.proofMaxPrice,
      };
    }
    const ps = referenceReceipt.publicSignals;
    return {
      settled: true,
      txHash: referenceReceipt.transactions.settleRfq,
      explorerUrl: `https://stellar.expert/explorer/testnet/tx/${referenceReceipt.transactions.settleRfq}`,
      epochId: referenceReceipt.epochId,
      aspRoot: ps[1],
      buyerNullifier: ps[8],
      sellerNullifier: ps[9],
      newBuyerNote: ps[10],
      newSellerNote: ps[11],
      newBalRoot: (referenceReceipt as { postSettleBalRoot?: string }).postSettleBalRoot || ps[0],
      proofMinPrice: BigInt(referenceReceipt.oracleSnapshot.proofCollarMin7Dec),
      proofMaxPrice: BigInt(referenceReceipt.oracleSnapshot.proofCollarMax7Dec),
    };
  }, [session, derivedPricing]);

  const privateView: PrivateDeskView = useMemo(() => {
    if (session) {
      const q = session.quoted;
      const s = session.settled;
      const notional = s
        ? session.alphaOldQuote - s.buyerNewQuote
        : q?.notional ?? derivedPricing.notional;
      const fillSize = s ? s.buyerNewBase : q?.fillSize ?? derivedPricing.fillSize;
      return {
        alphaDeskId: session.alphaDeskId.toString(),
        betaDeskId: session.betaDeskId.toString(),
        alphaMuxedW: session.alphaMuxedW,
        betaMuxedW: session.betaMuxedW,
        alphaPreQuote: session.alphaOldQuote,
        alphaPreBase: 0n,
        alphaPostQuote: s ? s.buyerNewQuote : session.alphaOldQuote - notional,
        alphaPostBase: s ? s.buyerNewBase : fillSize,
        betaPreQuote: 0n,
        betaPreBase: session.betaOldBase,
        betaPostQuote: s ? s.sellerNewQuote : notional,
        betaPostBase: s ? s.sellerNewBase : session.betaOldBase - fillSize,
        execPrice: q?.execPrice ?? derivedPricing.execPrice,
        fillSize,
        notional,
        settled: Boolean(s),
        withdrawn: Boolean(session.withdrawn),
        withdrawTxUrl: session.withdrawn?.explorerUrl,
        deliveredTustb: session.withdrawn?.deliveredTustb,
      };
    }
    const refFair = BigInt(referenceReceipt.oracleSnapshot.fairXlmPerTustb7Dec);
    const refFill = 50_000_000n;
    const refNotional = (refFill * refFair) / PRICE_SCALE;
    return {
      alphaDeskId: referenceReceipt.deskAlpha.deskId,
      betaDeskId: referenceReceipt.deskBeta.deskId,
      alphaMuxedW: referenceReceipt.deskAlpha.muxedDepositAddress,
      betaMuxedW: referenceReceipt.deskBeta.muxedDepositAddress,
      alphaPreQuote: 1_000_000_000n,
      alphaPreBase: 0n,
      alphaPostQuote: 1_000_000_000n - refNotional,
      alphaPostBase: refFill,
      betaPreQuote: 0n,
      betaPreBase: 100_000_000n,
      betaPostQuote: refNotional,
      betaPostBase: 100_000_000n - refFill,
      execPrice: refFair,
      fillSize: refFill,
      notional: refNotional,
      settled: true,
      withdrawn: true,
      withdrawTxUrl: `https://stellar.expert/explorer/testnet/tx/${referenceReceipt.transactions.withdrawAlpha}`,
      deliveredTustb: refFill,
    };
  }, [session, derivedPricing]);

  const blockedCount = Object.values(attackResults).filter((r) => r.status === 'rejected').length;
  const activeContractId = session?.clearinghouseId || TESTNET_CONFIG.referenceClearinghouseId;
  const xlmUsdFormatted = collar ? (Number(collar.rawUsd8Dec) / 1e8).toFixed(4) : '—';
  const fairFormatted = collar ? formatFixed7(collar.fairPrice, 2) : '—';
  const txUrl = (h?: string) => (h ? `https://stellar.expert/explorer/testnet/tx/${h}` : undefined);

  const handleCopyContract = () => {
    void navigator.clipboard?.writeText(activeContractId);
    setCopiedContract(true);
    setTimeout(() => setCopiedContract(false), 1600);
  };

  const pipelineSteps = [
    {
      idx: 1 as const,
      title: 'CAP-84 Fund',
      sub: 'W… Muxed',
      done: stage === 'reference' || ['funded', 'quoted', 'settled', 'withdrawn'].includes(stage),
      running: runningStep === 1,
      active: !busy && stage === 'launching',
      metric:
        telemetry.depositCpu !== null
          ? `${(telemetry.depositCpu / 1e6).toFixed(1)}M CPU`
          : null,
      link: txUrl(
        session ? session.txHashes.depositBeta : TESTNET_CONFIG.referenceTransactions.depositBeta
      ),
    },
    {
      idx: 2 as const,
      title: 'ML-DSA-65 Quote',
      sub: 'Quote Tree',
      done: stage === 'reference' || ['quoted', 'settled', 'withdrawn'].includes(stage),
      running: runningStep === 2,
      active: !busy && stage === 'funded',
      metric:
        telemetry.commitQuoteCpu !== null
          ? `${(telemetry.commitQuoteCpu / 1e6).toFixed(1)}M CPU`
          : null,
      link: txUrl(
        session
          ? session.txHashes.commitQuoteBeta
          : TESTNET_CONFIG.referenceTransactions.commitQuoteBeta
      ),
    },
    {
      idx: 3 as const,
      title: 'Groth16 Settle',
      sub: 'BN254 Proof',
      done: stage === 'reference' || ['settled', 'withdrawn'].includes(stage),
      running: runningStep === 3,
      active: !busy && stage === 'quoted',
      metric:
        telemetry.settleCpu !== null
          ? `${telemetry.proveMs ?? 810}ms · ${(telemetry.settleCpu / 1e6).toFixed(1)}M`
          : null,
      link: txUrl(
        session ? session.txHashes.settleRfq : TESTNET_CONFIG.referenceTransactions.settleRfq
      ),
    },
    {
      idx: 4 as const,
      title: 'PQ Exit',
      sub: 'tUSTB Delivery',
      done: stage === 'reference' || stage === 'withdrawn',
      running: runningStep === 4,
      active: !busy && stage === 'settled',
      metric:
        telemetry.withdrawCpu !== null
          ? `${(telemetry.withdrawCpu / 1e6).toFixed(1)}M CPU`
          : null,
      link: txUrl(
        session
          ? session.txHashes.withdrawAlpha
          : TESTNET_CONFIG.referenceTransactions.withdrawAlpha
      ),
    },
  ];

  const bidSliderPct = ((buyerBidBps - -250) / (300 - -250)) * 100;
  const askSliderPct = ((sellerAskBps - -300) / (250 - -300)) * 100;
  const lotSliderPct = ((orderSizeTustb - 1) / (8 - 1)) * 100;

  const isMidSession = stage === 'funded' || stage === 'quoted' || stage === 'settled';

  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100 pb-16">
      {/* MINIMALIST TOP BAR */}
      <header className="sticky top-0 z-30 border-b border-white/[0.1] bg-[#09090b]/90 backdrop-blur-xl">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 h-14 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="h-7 w-7 rounded-lg bg-white/[0.08] border border-white/[0.16] flex items-center justify-center shrink-0">
              <Shield className="h-3.5 w-3.5 text-white" />
            </div>
            <span className="font-semibold tracking-tight text-white text-sm">VEIL-30</span>
            <span className="hidden sm:inline-block rounded-md border border-white/[0.12] bg-white/[0.05] px-2 py-0.5 text-xs text-zinc-200">
              Protocol 30
            </span>
          </div>

          <div className="flex items-center gap-2 text-xs">
            <div className="hidden md:flex items-center gap-2 rounded-lg border border-white/[0.12] bg-[#121215] px-3 py-1.5 text-zinc-200 tabular-nums">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              <span className="text-zinc-400">XLM/USD</span>
              <span className="font-mono text-white font-medium">${xlmUsdFormatted}</span>
              <span className="text-zinc-600">·</span>
              <span className="font-mono text-zinc-200">{fairFormatted} XLM/tUSTB</span>
              <button
                onClick={() => void refreshOracleAndLedger()}
                disabled={collarLoading}
                title="Refresh live RedStone oracle"
                className="ml-0.5 text-zinc-400 hover:text-white transition"
              >
                <RefreshCw className={`h-3 w-3 ${collarLoading ? 'animate-spin' : ''}`} />
              </button>
            </div>

            <div className="inline-flex items-center rounded-lg border border-white/[0.12] bg-[#121215] overflow-hidden font-mono">
              <a
                href={`https://stellar.expert/explorer/testnet/contract/${activeContractId}`}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 px-2.5 sm:px-3 py-1.5 text-zinc-100 hover:text-white transition"
              >
                <span>{activeContractId.slice(0, 6)}…{activeContractId.slice(-4)}</span>
                <ExternalLink className="h-3 w-3 text-zinc-400" />
              </a>
              <button
                onClick={handleCopyContract}
                title="Copy contract address"
                className="border-l border-white/[0.1] px-2 py-1.5 text-zinc-400 hover:text-white hover:bg-white/[0.06] transition"
              >
                {copiedContract ? (
                  <Check className="h-3 w-3 text-emerald-400" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
              </button>
            </div>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 sm:px-6 pt-7 space-y-5">
        {/* HERO + LIVE TELEMETRY 4-STEP PIPELINE */}
        <section className="veil-surface rounded-xl p-5 sm:p-7">
          <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-5">
            <div>
              <h1 className="text-2xl sm:text-[28px] font-semibold tracking-[-0.025em] text-white leading-tight">
                Dark Institutional Treasury Clearing
              </h1>
              <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
                {[
                  ['CAP-87', 'ML-DSA-65'],
                  ['BN254', 'Groth16'],
                  ['CAP-84', 'W… Muxed'],
                  ['RedStone', '±5% Collar'],
                ].map(([tag, name]) => (
                  <span
                    key={name}
                    className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.12] bg-white/[0.05] px-2.5 py-1 text-xs"
                  >
                    <span className="font-mono text-zinc-400">{tag}</span>
                    <span className="text-zinc-100 font-medium">{name}</span>
                  </span>
                ))}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              {!isMidSession ? (
                <>
                  <button
                    onClick={() => void handleRunFullDemo()}
                    disabled={busy}
                    className="inline-flex items-center gap-2 rounded-lg bg-white px-4 py-2.5 text-[13px] font-semibold text-zinc-950 hover:bg-zinc-100 active:scale-[0.99] transition disabled:opacity-60"
                  >
                    {busy ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Play className="h-3.5 w-3.5 fill-current" />
                    )}
                    {busy ? `Running (${elapsedSec.toFixed(0)}s)…` : 'Run Full Live Demo'}
                  </button>
                  <button
                    onClick={() => void handleStepByStepLaunch()}
                    disabled={busy}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.15] bg-white/[0.05] px-3.5 py-2.5 text-[13px] font-medium text-zinc-100 hover:bg-white/[0.1] hover:text-white active:scale-[0.99] transition disabled:opacity-45"
                  >
                    <SlidersHorizontal className="h-3.5 w-3.5 text-zinc-300" />
                    Step-by-Step
                  </button>
                </>
              ) : (
                <button
                  onClick={handleResetToReference}
                  disabled={busy}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.15] bg-white/[0.05] px-3.5 py-2 text-xs font-medium text-zinc-100 hover:bg-white/[0.1] hover:text-white transition disabled:opacity-45"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  Reset Session
                </button>
              )}
            </div>
          </div>

          {/* 4-Step Live Telemetry Pipeline */}
          <div className="mt-6 pt-5 border-t border-white/[0.09] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {pipelineSteps.map((step) => {
              const highlighted = step.running || step.active;
              return (
                <div
                  key={step.idx}
                  className={`rounded-lg border px-3.5 py-3 flex flex-col justify-between gap-2.5 transition-colors duration-150 ${
                    step.running
                      ? 'border-white/40 bg-white/[0.08]'
                      : step.active
                        ? 'border-white/25 bg-white/[0.05]'
                        : step.done
                          ? 'border-white/[0.1] bg-[#0b0b0e]'
                          : 'border-white/[0.08] bg-[#0b0b0e] opacity-80'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div
                      className={`h-5 w-5 rounded-full flex items-center justify-center font-mono text-xs font-medium shrink-0 ${
                        step.running
                          ? 'bg-white text-zinc-950'
                          : step.active
                            ? 'bg-white/20 text-white'
                            : step.done
                              ? 'bg-white/[0.08] text-emerald-400'
                              : 'bg-white/[0.08] text-zinc-300'
                      }`}
                    >
                      {step.running ? (
                        <Loader2 className="h-3 w-3 animate-spin" />
                      ) : step.done && !highlighted ? (
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      ) : (
                        step.idx
                      )}
                    </div>
                    <div className="min-w-0">
                      <div className="text-[13px] font-medium text-white truncate">
                        {step.title}
                      </div>
                      <div className="text-xs text-zinc-400 truncate">{step.sub}</div>
                    </div>
                  </div>

                  {/* Per-Stage Telemetry Strip */}
                  <div className="flex items-center justify-between gap-2 pt-2 border-t border-white/[0.07] font-mono text-xs tabular-nums">
                    <span
                      className={
                        step.running
                          ? 'text-white'
                          : step.done
                            ? 'text-zinc-300'
                            : 'text-zinc-400'
                      }
                    >
                      {step.running
                        ? `Live · ${elapsedSec.toFixed(1)}s`
                        : step.done && step.metric
                          ? step.metric
                          : 'Queued'}
                    </span>
                    {step.done && !step.running && step.link && (
                      <a
                        href={step.link}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-0.5 text-zinc-300 hover:text-white transition shrink-0"
                      >
                        Tx <ArrowUpRight className="h-3 w-3" />
                      </a>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Live Consensus Progress Rail */}
          {busy && busyMessage && (
            <div className="mt-4 space-y-2 veil-enter">
              <div className="flex items-center justify-between gap-3 text-[13px] text-zinc-100 tabular-nums">
                <span className="inline-flex items-center gap-2 truncate">
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-white shrink-0" />
                  <span className="truncate">{busyMessage}</span>
                </span>
                <span className="font-mono text-xs text-zinc-300 shrink-0">
                  {elapsedSec.toFixed(1)}s · {progressPct}%
                </span>
              </div>
              <div className="h-1.5 rounded-full bg-white/[0.12] overflow-hidden">
                <div
                  className="h-full rounded-full bg-white transition-all duration-500"
                  style={{ width: `${Math.max(5, progressPct)}%` }}
                />
              </div>
            </div>
          )}

          {errorBanner && !busy && (
            <div className="mt-4 veil-enter rounded-lg border border-rose-500/35 bg-rose-500/10 px-4 py-2.5 text-xs font-mono text-rose-300 flex items-center justify-between gap-3">
              <span className="truncate">{errorBanner}</span>
              <button
                onClick={() => setErrorBanner(null)}
                className="text-rose-200 hover:text-white shrink-0"
              >
                Dismiss
              </button>
            </div>
          )}
        </section>

        {/* SEGMENTED NAVIGATION TABS */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <div className="inline-flex flex-wrap rounded-lg border border-white/[0.12] bg-[#121215] p-1 gap-1">
            {[
              { id: 'desk' as const, label: 'Settlement Desk', icon: Layers },
              {
                id: 'attacks' as const,
                label: 'Attack Lab',
                icon: ShieldAlert,
                badge: blockedCount > 0 ? `${blockedCount}/4 Blocked` : '4 Live VM',
              },
              {
                id: 'audit' as const,
                label: 'Benchmarks & Audit',
                icon: BarChart3,
              },
            ].map((tab) => {
              const Icon = tab.icon;
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex items-center gap-2 rounded-md px-3.5 py-1.5 text-[13px] font-medium transition ${
                    active
                      ? 'bg-white/[0.14] text-white'
                      : 'text-zinc-300 hover:text-white'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  <span>{tab.label}</span>
                  {tab.badge && (
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono text-[11px] ${
                        blockedCount === 4
                          ? 'bg-emerald-500/20 text-emerald-300'
                          : 'bg-white/[0.08] text-zinc-200'
                      }`}
                    >
                      {tab.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          <div className="text-xs text-zinc-400">
            {stage === 'reference'
              ? 'Verified Reference Contract · Stellar Testnet'
              : `Live Isolated Session · ${activeContractId.slice(0, 8)}…`}
          </div>
        </div>

        {/* TAB 1: SETTLEMENT DESK */}
        {activeTab === 'desk' && (
          <div className="space-y-4 veil-enter">
            {/* Contextual Single-Action Bar */}
            {stage === 'funded' && (
              <div className="veil-enter veil-surface rounded-xl px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
                <div className="text-[13px] text-zinc-200">
                  <strong className="font-medium text-white">Desks Funded via CAP-84 W…</strong>
                  <span className="text-zinc-300 ml-2">
                    Adjust sealed Bid/Ask/Lot below, then sign with ML-DSA-65.
                  </span>
                </div>
                <button
                  onClick={() => void handleManualStep2()}
                  disabled={busy || !derivedPricing.validMatch}
                  className="inline-flex items-center gap-2 rounded-lg bg-white px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-zinc-100 active:scale-[0.98] transition disabled:opacity-45"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  Step 2 · Sign & Commit Quotes
                </button>
              </div>
            )}

            {stage === 'quoted' && (
              <div className="veil-enter veil-surface rounded-xl px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
                <div className="text-[13px] text-zinc-200">
                  <strong className="font-medium text-white">Quotes Sealed in Quote Tree</strong>
                  <span className="text-zinc-300 ml-2">
                    Ready to generate 12-input BN254 Groth16 proof in browser.
                  </span>
                </div>
                <button
                  onClick={() => void handleManualStep3()}
                  disabled={busy}
                  className="inline-flex items-center gap-2 rounded-lg bg-white px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-zinc-100 active:scale-[0.98] transition disabled:opacity-45"
                >
                  <Cpu className="h-3.5 w-3.5" />
                  Step 3 · Prove Groth16 & Settle
                </button>
              </div>
            )}

            {stage === 'settled' && (
              <div className="veil-enter veil-surface rounded-xl px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
                <div className="text-[13px] text-zinc-200">
                  <strong className="font-medium text-white">Atomic BN254 Settlement Confirmed</strong>
                  <span className="text-zinc-300 ml-2">
                    Desk Alpha can now exit shielded tUSTB using ML-DSA-65.
                  </span>
                </div>
                <button
                  onClick={() => void handleManualStep4()}
                  disabled={busy}
                  className="inline-flex items-center gap-2 rounded-lg bg-white px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-zinc-100 active:scale-[0.98] transition disabled:opacity-45"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Step 4 · Execute ML-DSA-65 Exit
                </button>
              </div>
            )}

            {stage === 'withdrawn' && (
              <div className="veil-enter veil-surface rounded-xl px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
                <div className="inline-flex items-center gap-2 text-[13px] text-white">
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                  <strong className="font-medium">Full Live Testnet Cycle Complete</strong>
                </div>
                <button
                  onClick={() => setActiveTab('attacks')}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.15] bg-white/[0.06] px-3.5 py-1.5 text-xs font-medium text-white hover:bg-white/[0.12] transition"
                >
                  Test Attack Lab
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            )}

            <CollarGauge
              collar={collar}
              buyerLimitPrice={derivedPricing.buyerLimitPrice}
              sellerLimitPrice={derivedPricing.sellerLimitPrice}
              execPrice={derivedPricing.execPrice}
              proofMinPrice={derivedPricing.proofMinPrice}
              proofMaxPrice={derivedPricing.proofMaxPrice}
            />

            {/* High-Contrast Monochrome 3-Slider Order Desk */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="veil-surface rounded-xl p-4">
                <div className="flex justify-between items-baseline mb-3">
                  <span className="text-[13px] font-medium text-zinc-200">Alpha Bid</span>
                  <span className="font-mono text-sm font-semibold text-white tabular-nums">
                    {formatFixed7(derivedPricing.buyerLimitPrice, 3)} XLM
                  </span>
                </div>
                <input
                  type="range"
                  min={-250}
                  max={300}
                  step={25}
                  value={buyerBidBps}
                  disabled={stage !== 'funded' && stage !== 'reference'}
                  onChange={(e) => setBuyerBidBps(Number(e.target.value))}
                  style={{ '--slider-pct': `${bidSliderPct}%` } as React.CSSProperties}
                  className="veil-slider"
                />
                <div className="mt-2.5 flex justify-between font-mono text-xs tabular-nums">
                  <span className="text-zinc-400">-2.5%</span>
                  <span className="text-zinc-100">
                    {buyerBidBps >= 0
                      ? `+${(buyerBidBps / 100).toFixed(2)}%`
                      : `${(buyerBidBps / 100).toFixed(2)}%`}{' '}
                    vs fair
                  </span>
                  <span className="text-zinc-400">+3.0%</span>
                </div>
              </div>

              <div className="veil-surface rounded-xl p-4">
                <div className="flex justify-between items-baseline mb-3">
                  <span className="text-[13px] font-medium text-zinc-200">Beta Ask</span>
                  <span className="font-mono text-sm font-semibold text-white tabular-nums">
                    {formatFixed7(derivedPricing.sellerLimitPrice, 3)} XLM
                  </span>
                </div>
                <input
                  type="range"
                  min={-300}
                  max={250}
                  step={25}
                  value={sellerAskBps}
                  disabled={stage !== 'funded' && stage !== 'reference'}
                  onChange={(e) => setSellerAskBps(Number(e.target.value))}
                  style={{ '--slider-pct': `${askSliderPct}%` } as React.CSSProperties}
                  className="veil-slider"
                />
                <div className="mt-2.5 flex justify-between font-mono text-xs tabular-nums">
                  <span className="text-zinc-400">-3.0%</span>
                  <span className="text-zinc-100">
                    {sellerAskBps >= 0
                      ? `+${(sellerAskBps / 100).toFixed(2)}%`
                      : `${(sellerAskBps / 100).toFixed(2)}%`}{' '}
                    vs fair
                  </span>
                  <span className="text-zinc-400">+2.5%</span>
                </div>
              </div>

              <div className="veil-surface rounded-xl p-4">
                <div className="flex justify-between items-baseline mb-3">
                  <span className="text-[13px] font-medium text-zinc-200">Lot Size</span>
                  <span className="font-mono text-sm font-semibold text-white tabular-nums">
                    {orderSizeTustb.toFixed(1)} tUSTB
                  </span>
                </div>
                <input
                  type="range"
                  min={1}
                  max={8}
                  step={0.5}
                  value={orderSizeTustb}
                  disabled={stage !== 'funded' && stage !== 'reference'}
                  onChange={(e) => setOrderSizeTustb(Number(e.target.value))}
                  style={{ '--slider-pct': `${lotSliderPct}%` } as React.CSSProperties}
                  className="veil-slider"
                />
                <div className="mt-2.5 flex justify-between font-mono text-xs tabular-nums">
                  <span className="text-zinc-400">1.0</span>
                  <span className="text-zinc-100">
                    Notional {formatFixed7(derivedPricing.notional, 2)} XLM
                  </span>
                  <span className="text-zinc-400">8.0</span>
                </div>
              </div>
            </div>

            <DualLedgerView publicView={publicView} privateView={privateView} />
          </div>
        )}

        {/* TAB 2: LIVE SOROBAN VM ATTACK LAB */}
        {activeTab === 'attacks' && (
          <AttackLab
            targetContractId={activeContractId}
            isReferenceTarget={!session}
            readyForPreSettleAttacks={stage !== 'launching'}
            readyForReplayAttack={
              stage === 'reference' || stage === 'settled' || stage === 'withdrawn'
            }
            results={attackResults}
            onRunAttack={(id) => void handleRunAttack(id)}
            onRunAllAttacks={() => void handleRunAllAttacks()}
          />
        )}

        {/* TAB 3: BENCHMARKS & AUDIT */}
        {activeTab === 'audit' && (
          <div className="space-y-4 veil-enter">
            <TelemetryPanel
              stats={telemetry}
              ledger={ledger}
              onDownloadReceipt={handleDownloadReceipt}
            />

            {/* Compact Live Testnet Tx Log */}
            <section className="veil-surface rounded-xl p-5 sm:p-6">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-[15px] font-medium text-white tracking-tight">
                  Testnet Transaction Trail
                </h3>
                <span className="font-mono text-xs text-zinc-400">
                  {logs.length} events · Protocol {ledger?.protocolVersion ?? 30}
                </span>
              </div>
              <div className="space-y-2 max-h-64 overflow-y-auto pr-1 text-[13px]">
                {logs.map((entry) => (
                  <div
                    key={entry.id}
                    className="veil-well flex items-center justify-between gap-3 rounded-lg px-3.5 py-2.5 hover:border-white/[0.16] transition"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className="font-mono text-xs text-zinc-400 shrink-0">{entry.time}</span>
                      <span
                        className={`rounded px-2 py-0.5 font-mono text-[11px] font-medium shrink-0 ${
                          entry.tone === 'ok'
                            ? 'bg-white/[0.08] text-emerald-400'
                            : entry.tone === 'warn'
                              ? 'bg-white/[0.08] text-zinc-200'
                              : entry.tone === 'err'
                                ? 'bg-rose-500/20 text-rose-300'
                                : 'bg-white/[0.08] text-zinc-200'
                        }`}
                      >
                        {entry.label}
                      </span>
                      <span className="text-zinc-200 truncate">{entry.detail}</span>
                    </div>
                    {entry.txUrl && (
                      <a
                        href={entry.txUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 font-mono text-xs text-zinc-300 hover:text-white transition shrink-0"
                      >
                        Explorer <ArrowUpRight className="h-3 w-3" />
                      </a>
                    )}
                  </div>
                ))}
              </div>
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
