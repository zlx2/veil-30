import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Address, Keypair, nativeToScVal, xdr } from '@stellar/stellar-sdk';
import type { Groth16ProofJson } from 'snarkjs';
import {
  Shield,
  Play,
  SlidersHorizontal,
  Loader2,
  ExternalLink,
  RefreshCw,
  ArrowUpRight,
  ShieldAlert,
  BarChart3,
  Layers,
  Copy,
  Check,
  Zap,
} from 'lucide-react';
import referenceReceipt from './config/reference-receipt.json';
import {
  ASP_TREE_DEPTH,
  BAL_TREE_DEPTH,
  CTX_QUOTE,
  CTX_WITHDRAW,
  POST_TRADE_NOTE_NONCE,
  PRICE_SCALE,
  QUOTE_TREE_DEPTH,
  PoseidonMerkleTree,
  buildCommitQuoteMessage,
  buildWithdrawMessage,
  bytesToHex,
  createBrowserPoseidonOps,
  encryptSettlementMemo,
  formatAgeCompact,
  formatFixed7,
  generateMlDsa65Keypair,
  hexToBytes,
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
  encodeMuxedAccountAddress,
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
import {
  ClearingStage,
  type PipelineGateItem,
  type PrivateDeskView,
  type PublicSettlementView,
} from './components/ClearingStage';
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
  alphaOldSecret: bigint;
  alphaOldNonce: bigint;
  betaOldSecret: bigint;
  betaOldNonce: bigint;
  alphaOldNote: bigint;
  betaOldNote: bigint;
  txHashes: Record<string, string>;
  quoted?: {
    buyerLimitPrice: bigint;
    sellerLimitPrice: bigint;
    execPrice: bigint;
    midRem: bigint;
    fillSize: bigint;
    notional: bigint;
    notionalRem: bigint;
    proofMinPrice: bigint;
    proofMaxPrice: bigint;
    buyerBodySalt: bigint;
    sellerBodySalt: bigint;
    buyerCancelSecret: bigint;
    sellerCancelSecret: bigint;
    buyerQuoteBody: bigint;
    sellerQuoteBody: bigint;
    buyerQuoteSig: Uint8Array;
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
    buyerMemo: Uint8Array;
    sellerMemo: Uint8Array;
    alphaNewSecret: bigint;
    betaNewSecret: bigint;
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
    destMuxedM: string;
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
      detail: `Desk Alpha withdrew 5.00 tUSTB + XLM via CAP-84 M… & FIPS-204 (${(
        referenceReceipt.telemetry.withdrawCpuInstructions / 1e6
      ).toFixed(2)}M CPU)`,
      txUrl: explorer(tx.withdrawAlpha),
      tone: 'ok',
    },
    {
      id: 5,
      time: refTime,
      label: 'BN254 SETTLE_RFQ',
      detail: `22,145-constraint Groth16 + AES-GCM memos + RedStone (${(
        referenceReceipt.telemetry.settleCpuInstructions / 1e6
      ).toFixed(2)}M CPU)`,
      txUrl: explorer(tx.settleRfq),
      tone: 'ok',
    },
    {
      id: 4,
      time: refTime,
      label: 'CAP-87 QUOTES',
      detail: `2x 3,309B ML-DSA-65 quotes sealed in Per-Epoch Quote Tree (${(
        referenceReceipt.telemetry.commitQuoteCpuInstructions / 1e6
      ).toFixed(2)}M CPU)`,
      txUrl: explorer(tx.commitQuoteBeta),
      tone: 'ok',
    },
    {
      id: 3,
      time: refTime,
      label: 'CAP-84 DEPOSITS',
      detail: `100 XLM + 10 tUSTB shielded via W… + hiding salt_comm (${(
        referenceReceipt.telemetry.depositCpuInstructions / 1e6
      ).toFixed(2)}M CPU)`,
      txUrl: explorer(tx.depositBeta),
      tone: 'ok',
    },
    {
      id: 2,
      time: refTime,
      label: 'BOOTSTRAP SESSION',
      detail: 'Depth-10 ASP (1,024 desks) + Epoch #1 onboarded in 1 tx',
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
    mlDsaSignMs: referenceReceipt.telemetry.mlDsaSignMs,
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
    setBusyMessage('Wave 4/4 · Routing 100 XLM + 10 tUSTB via CAP-84 W… + hiding salt_comm…');
    const ops = await opsPromise;
    const alphaW = encodeMuxedContractAddress(deployed.contractId, alphaDeskId);
    const betaW = encodeMuxedContractAddress(deployed.contractId, betaDeskId);
    const alphaOldQuote = 1_000_000_000n;
    const betaOldBase = 100_000_000n;
    const alphaOldSecret = randomFieldSalt();
    const alphaOldNonce = randomFieldSalt();
    const betaOldSecret = randomFieldSalt();
    const betaOldNonce = randomFieldSalt();
    const alphaOldSaltComm = ops.saltCommitment(alphaOldSecret, alphaOldNonce);
    const betaOldSaltComm = ops.saltCommitment(betaOldSecret, betaOldNonce);

    // Sequential Merkle insertions respect Soroban's deterministic storage footprint on BalRootHistory.
    // On-chain deposit_margin receives ONLY the hiding salt_comm (never note_secret!).
    const depAlpha = await invokeContractSend(adminKp, deployed.contractId, 'deposit_margin', [
      Address.fromString(adminKp.publicKey()).toScVal(),
      alphaW.scVal,
      nativeToScVal(false, { type: 'bool' }),
      nativeToScVal(alphaOldQuote, { type: 'i128' }),
      nativeToScVal(alphaOldSaltComm, { type: 'u256' }),
    ]);
    pct(88);
    const depBeta = await invokeContractSend(betaKp, deployed.contractId, 'deposit_margin', [
      Address.fromString(betaKp.publicKey()).toScVal(),
      betaW.scVal,
      nativeToScVal(true, { type: 'bool' }),
      nativeToScVal(betaOldBase, { type: 'i128' }),
      nativeToScVal(betaOldSaltComm, { type: 'u256' }),
    ]);

    const aspTree = new PoseidonMerkleTree(ASP_TREE_DEPTH, ops.hash2);
    const alphaAspIdx = aspTree.insert(ops.aspLeaf(alphaDeskId, alphaPq.pkHash)).index;
    const betaAspIdx = aspTree.insert(ops.aspLeaf(betaDeskId, betaPq.pkHash)).index;
    const alphaOldNote = ops.noteCommitment(alphaDeskId, alphaOldQuote, 0n, alphaOldSaltComm);
    const betaOldNote = ops.noteCommitment(betaDeskId, 0n, betaOldBase, betaOldSaltComm);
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
      alphaOldSecret,
      alphaOldNonce,
      betaOldSecret,
      betaOldNonce,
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
    const priceSum = buyerLimitPrice + sellerLimitPrice;
    const execPrice = priceSum / 2n;
    const midRem = priceSum % 2n;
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

    const buyerBodySalt = randomFieldSalt();
    const sellerBodySalt = randomFieldSalt();
    const buyerCancelSecret = randomFieldSalt();
    const sellerCancelSecret = randomFieldSalt();
    const buyerQuoteBody = cur.ops.quoteBodyCommitment(
      0n,
      buyerLimitPrice,
      fillSize,
      buyerBodySalt,
      buyerCancelSecret,
      cur.epochId
    );
    const sellerQuoteBody = cur.ops.quoteBodyCommitment(
      1n,
      sellerLimitPrice,
      fillSize,
      sellerBodySalt,
      sellerCancelSecret,
      cur.epochId
    );
    const buyerQuoteComm = cur.ops.boundQuoteCommitment(
      cur.alphaDeskId,
      cur.epochId,
      buyerQuoteBody
    );
    const sellerQuoteComm = cur.ops.boundQuoteCommitment(
      cur.betaDeskId,
      cur.epochId,
      sellerQuoteBody
    );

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
    setBusyMessage('Verifying CAP-87 ML-DSA-65 quotes into Per-Epoch Depth-6 Quote Tree…');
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
    const buyerQuoteNullifier = cur.ops.quoteNullifier(buyerQuoteComm, buyerCancelSecret);
    const sellerQuoteNullifier = cur.ops.quoteNullifier(sellerQuoteComm, sellerCancelSecret);

    appendLog(
      'CAP-87 QUOTES SEALED',
      `2x ML-DSA-65 signed (${(msA + msB).toFixed(1)}ms) · Per-Epoch Quote Tree (${(
        commitA.metrics.instructions / 1e6
      ).toFixed(1)}M CPU)`,
      'ok',
      commitB.explorerUrl
    );

    setTelemetry((prev) => ({
      ...prev,
      mlDsaSignMs: Math.round(((msA + msB) / 2) * 10) / 10,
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
        midRem,
        fillSize,
        notional,
        notionalRem,
        proofMinPrice,
        proofMaxPrice,
        buyerBodySalt,
        sellerBodySalt,
        buyerCancelSecret,
        sellerCancelSecret,
        buyerQuoteBody,
        sellerQuoteBody,
        buyerQuoteSig: bSig,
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
    setBusyMessage('Proving 22,145-constraint unlinkable BN254 Groth16 circuit in browser…');

    const alphaNewSecret = cur.ops.deriveNextNoteSecret(cur.alphaOldSecret, q.buyerBodySalt);
    const betaNewSecret = cur.ops.deriveNextNoteSecret(cur.betaOldSecret, q.sellerBodySalt);
    const alphaNewSaltComm = cur.ops.deriveNextSaltComm(alphaNewSecret);
    const betaNewSaltComm = cur.ops.deriveNextSaltComm(betaNewSecret);
    const buyerNullifier = cur.ops.noteNullifier(
      cur.alphaDeskId,
      cur.alphaOldSecret,
      cur.alphaOldNote
    );
    const sellerNullifier = cur.ops.noteNullifier(
      cur.betaDeskId,
      cur.betaOldSecret,
      cur.betaOldNote
    );

    const buyerNewQuote = cur.alphaOldQuote - q.notional;
    const buyerNewBase = q.fillSize;
    const sellerNewQuote = q.notional;
    const sellerNewBase = cur.betaOldBase - q.fillSize;

    const newBuyerNote = cur.ops.noteCommitment(
      cur.alphaDeskId,
      buyerNewQuote,
      buyerNewBase,
      alphaNewSaltComm
    );
    const newSellerNote = cur.ops.noteCommitment(
      cur.betaDeskId,
      sellerNewQuote,
      sellerNewBase,
      betaNewSaltComm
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
      proof_min_price: toStr(q.proofMinPrice),
      proof_max_price: toStr(q.proofMaxPrice),
      buyer_nullifier: toStr(buyerNullifier),
      seller_nullifier: toStr(sellerNullifier),
      new_buyer_note: toStr(newBuyerNote),
      new_seller_note: toStr(newSellerNote),

      buyer_desk_id: toStr(cur.alphaDeskId),
      buyer_pk_hash: toStr(cur.alphaPq.pkHash),
      buyer_limit_price: toStr(q.buyerLimitPrice),
      buyer_size: toStr(q.fillSize),
      buyer_body_salt: toStr(q.buyerBodySalt),
      buyer_cancel_secret: toStr(q.buyerCancelSecret),
      buyer_old_quote_bal: toStr(cur.alphaOldQuote),
      buyer_old_base_bal: '0',
      buyer_old_note_secret: toStr(cur.alphaOldSecret),
      buyer_old_note_nonce: toStr(cur.alphaOldNonce),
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
      seller_body_salt: toStr(q.sellerBodySalt),
      seller_cancel_secret: toStr(q.sellerCancelSecret),
      seller_old_quote_bal: '0',
      seller_old_base_bal: toStr(cur.betaOldBase),
      seller_old_note_secret: toStr(cur.betaOldSecret),
      seller_old_note_nonce: toStr(cur.betaOldNonce),
      seller_bal_path: sBalProof.pathElements.map(toStr),
      seller_bal_indices: sBalProof.pathIndices.map((x) => x.toString()),
      seller_asp_path: sAspProof.pathElements.map(toStr),
      seller_asp_indices: sAspProof.pathIndices.map((x) => x.toString()),
      seller_quote_path: sQProof.pathElements.map(toStr),
      seller_quote_indices: sQProof.pathIndices.map((x) => x.toString()),

      exec_price: toStr(q.execPrice),
      mid_rem: toStr(q.midRem),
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

    // Derive AES-256-GCM memo keys from old_note_secret (never disclosed on-chain, even after withdraw_margin)
    const [buyerMemo, sellerMemo] = await Promise.all([
      encryptSettlementMemo(`VEIL30:MEMO:V3:${cur.alphaOldSecret.toString(16)}`, {
        f: q.fillSize.toString(),
        p: q.execPrice.toString(),
        q: buyerNewQuote.toString(),
        b: buyerNewBase.toString(),
      }),
      encryptSettlementMemo(`VEIL30:MEMO:V3:${cur.betaOldSecret.toString(16)}`, {
        f: q.fillSize.toString(),
        p: q.execPrice.toString(),
        q: sellerNewQuote.toString(),
        b: sellerNewBase.toString(),
      }),
    ]);

    setProgressPct(Math.round((pctStart + pctEnd) / 2));
    setBusyMessage('Verifying BN254 pairing + RedStone collar + AES-GCM memos on Stellar…');
    const settleRes = await invokeContractSend(cur.adminKp, cur.clearinghouseId, 'settle_rfq', [
      encodeProofScVal(proof),
      encodeSettlementPublicInputsScVal(pubInputs),
      xdr.ScVal.scvBytes(Buffer.from(buyerMemo)),
      xdr.ScVal.scvBytes(Buffer.from(sellerMemo)),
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
        buyerMemo,
        sellerMemo,
        alphaNewSecret,
        betaNewSecret,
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
    setBusyMessage('Signing CAP-87 ML-DSA-65 + CAP-84 M… muxed withdrawal…');
    await cur.exitFundingPromise;
    const exitKp = cur.exitKp;
    const exitMuxedId = 7777n;
    const exitMuxed = encodeMuxedAccountAddress(exitKp.publicKey(), exitMuxedId);

    const wProof = cur.balTree.proof(s.newBuyerIdx);
    const wMsg = buildWithdrawMessage(
      NETWORK_ID,
      cur.clearinghouseId,
      exitKp.publicKey(),
      exitMuxedId,
      cur.alphaDeskId,
      s.buyerNewQuote,
      s.buyerNewBase,
      s.alphaNewSecret,
      POST_TRADE_NOTE_NONCE
    );
    const { signature: wSig, signMs } = signMlDsa65(wMsg, cur.alphaPq.secretKey, CTX_WITHDRAW);

    setProgressPct(Math.round((pctStart + pctEnd) / 2));
    setBusyMessage('Verifying ML-DSA-65 + Depth-10 Merkle proof & delivering tUSTB to M……');
    const withdrawRes = await invokeContractSend(
      cur.adminKp,
      cur.clearinghouseId,
      'withdraw_margin',
      [
        exitMuxed.scVal,
        nativeToScVal(cur.alphaDeskId, { type: 'u64' }),
        nativeToScVal(s.buyerNewQuote, { type: 'i128' }),
        nativeToScVal(s.buyerNewBase, { type: 'i128' }),
        nativeToScVal(s.alphaNewSecret, { type: 'u256' }),
        nativeToScVal(POST_TRADE_NOTE_NONCE, { type: 'u256' }),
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
      )} XLM to M… (${signMs}ms sign)`,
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
        destMuxedM: exitMuxed.mStr,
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
      mlDsaSignMs: referenceReceipt.telemetry.mlDsaSignMs,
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
        let epochId: bigint;
        let deskId: bigint;
        let qBody: bigint;
        let validSig: Uint8Array;

        if (session?.quoted) {
          epochId = session.epochId;
          deskId = session.alphaDeskId;
          qBody = session.quoted.buyerQuoteBody;
          validSig = session.quoted.buyerQuoteSig;
        } else if (session) {
          epochId = session.epochId;
          deskId = session.alphaDeskId;
          qBody = randomFieldSalt();
          const msg = buildCommitQuoteMessage(NETWORK_ID, targetContractId, epochId, deskId, qBody);
          validSig = signMlDsa65(msg, session.alphaPq.secretKey, CTX_QUOTE).signature;
        } else {
          // Reference target: flip 1 bit of the REAL registered on-chain commitQuoteAlpha ML-DSA-65 signature!
          const sample = referenceReceipt.referenceQuoteAttackSample;
          epochId = BigInt(sample.epochId);
          deskId = BigInt(sample.deskId);
          qBody = BigInt(sample.quoteBodyComm);
          validSig = hexToBytes(sample.mlDsaSignatureHex);
        }

        const forged = new Uint8Array(validSig);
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

      const refBuyerMemo = hexToBytes(referenceReceipt.buyerMemoHex);
      const refSellerMemo = hexToBytes(referenceReceipt.sellerMemoHex);

      if (attackId === 'replay') {
        let proof: Groth16ProofJson;
        let pubInputs: SettlementPublicInputsPayload;
        let bMemo: Uint8Array;
        let sMemo: Uint8Array;
        if (session?.settled) {
          proof = session.settled.proof;
          pubInputs = session.settled.pubInputs;
          bMemo = session.settled.buyerMemo;
          sMemo = session.settled.sellerMemo;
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
          bMemo = refBuyerMemo;
          sMemo = refSellerMemo;
        } else {
          throw new Error('Complete Step 3 settlement first to test replay on this session.');
        }

        const res = await simulateExpectOnChainRejection(signerPub, targetContractId, 'settle_rfq', [
          encodeProofScVal(proof),
          encodeSettlementPublicInputsScVal(pubInputs),
          xdr.ScVal.scvBytes(Buffer.from(bMemo)),
          xdr.ScVal.scvBytes(Buffer.from(sMemo)),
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

      // Attacks 1 (#29 BN254) & 2 (#28 RedStone Collar): use valid roots + live collar + unspent nullifiers
      // with real new_buyer_note + 1n mutation (Attack 1) or +10% collar breach (Attack 2).
      const liveCollar = collar ?? (await fetchLiveRedStoneCollar(targetContractId));
      const validProofMin = (liveCollar.fairPrice * 9650n) / 10000n;
      const validProofMax = (liveCollar.fairPrice * 10350n) / 10000n;

      const baseProof: Groth16ProofJson =
        session?.settled?.proof ?? (referenceReceipt.proof as Groth16ProofJson);
      const bMemo = session?.settled?.buyerMemo ?? refBuyerMemo;
      const sMemo = session?.settled?.sellerMemo ?? refSellerMemo;

      const oldBalRoot = session
        ? session.settled?.pubInputs.old_bal_root ?? session.balTree.root()
        : BigInt(referenceReceipt.publicSignals[0]);
      const aspRoot = session ? session.aspTree.root() : BigInt(referenceReceipt.publicSignals[1]);
      const quoteRoot = session
        ? session.quoted?.quoteRoot ?? session.quoteTree.root()
        : BigInt(referenceReceipt.publicSignals[2]);
      const epochId = session ? session.epochId : BigInt(referenceReceipt.epochId);
      const baseNewBuyerNote = session?.settled
        ? session.settled.pubInputs.new_buyer_note
        : BigInt(referenceReceipt.publicSignals[10]);
      const baseNewSellerNote = session?.settled
        ? session.settled.pubInputs.new_seller_note
        : BigInt(referenceReceipt.publicSignals[11]);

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
        new_buyer_note: attackId === 'insolvency' ? baseNewBuyerNote + 1n : baseNewBuyerNote,
        new_seller_note: baseNewSellerNote,
      };

      const res = await simulateExpectOnChainRejection(signerPub, targetContractId, 'settle_rfq', [
        encodeProofScVal(baseProof),
        encodeSettlementPublicInputsScVal(freshUnspentPub),
        xdr.ScVal.scvBytes(Buffer.from(bMemo)),
        xdr.ScVal.scvBytes(Buffer.from(sMemo)),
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
            schema: 'veil30-settlement-receipt-v3',
            generatedAt: new Date().toISOString(),
            network: 'testnet',
            rpcUrl: TESTNET_CONFIG.rpcUrl,
            clearinghouseId: session.clearinghouseId,
            clearinghouseWasmHash: TESTNET_CONFIG.clearinghouseWasmHash,
            tustbTokenId: TESTNET_CONFIG.tustbTokenId,
            tustbWasmHash: TESTNET_CONFIG.tustbWasmHash,
            xlmSacId: TESTNET_CONFIG.xlmSacId,
            redstoneOracleId: TESTNET_CONFIG.redstoneOracleId,
            epochId: session.epochId.toString(),
            aspRoot: session.aspTree.root().toString(),
            quoteRoot: session.quoted.quoteRoot.toString(),
            postSettleBalRoot: session.settled.newBalRoot.toString(),
            buyerMemoHex: bytesToHex(session.settled.buyerMemo),
            sellerMemoHex: bytesToHex(session.settled.sellerMemo),
            deskAlpha: {
              deskId: session.alphaDeskId.toString(),
              muxedDepositAddress: session.alphaMuxedW,
              mlDsa65PublicKeyBytes: session.alphaPq.publicKey.length,
              pkHash: session.alphaPq.pkHash.toString(),
              withdrawDestination: session.withdrawn?.destMuxedM ?? null,
              withdrawBaseAddress: session.withdrawn?.destPubKey ?? null,
              withdrawMuxedId: session.withdrawn ? '7777' : null,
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
        isLivePreview: !Boolean(s),
      };
    }
    const previewNotional = derivedPricing.notional;
    const previewFill = derivedPricing.fillSize;
    return {
      alphaDeskId: referenceReceipt.deskAlpha.deskId,
      betaDeskId: referenceReceipt.deskBeta.deskId,
      alphaMuxedW: referenceReceipt.deskAlpha.muxedDepositAddress,
      betaMuxedW: referenceReceipt.deskBeta.muxedDepositAddress,
      alphaPreQuote: 1_000_000_000n,
      alphaPreBase: 0n,
      alphaPostQuote: 1_000_000_000n - previewNotional,
      alphaPostBase: previewFill,
      betaPreQuote: 0n,
      betaPreBase: 100_000_000n,
      betaPostQuote: previewNotional,
      betaPostBase: 100_000_000n - previewFill,
      execPrice: derivedPricing.execPrice,
      fillSize: previewFill,
      notional: previewNotional,
      settled: true,
      withdrawn: true,
      withdrawTxUrl: `https://stellar.expert/explorer/testnet/tx/${referenceReceipt.transactions.withdrawAlpha}`,
      deliveredTustb: 50_000_000n,
      isLivePreview: true,
    };
  }, [session, derivedPricing]);

  const blockedCount = Object.values(attackResults).filter((r) => r.status === 'rejected').length;
  const activeContractId = session?.clearinghouseId || TESTNET_CONFIG.referenceClearinghouseId;
  const xlmUsdFormatted = collar ? (Number(collar.rawUsd8Dec) / 1e8).toFixed(4) : '—';
  const fairFormatted = collar ? formatFixed7(collar.fairPrice, 2) : '—';
  const oracleAgeLabel = useMemo(() => {
    if (!collar) return null;
    const effSec = Math.floor(
      Number(
        collar.oraclePackageTsMs < collar.oracleWriteTsMs
          ? collar.oraclePackageTsMs
          : collar.oracleWriteTsMs
      ) / 1000
    );
    const nowSec = ledger?.closeTimeSec || Math.floor(Date.now() / 1000);
    return formatAgeCompact(Math.max(0, nowSec - effSec));
  }, [collar, ledger?.closeTimeSec]);
  const txUrl = (h?: string) => (h ? `https://stellar.expert/explorer/testnet/tx/${h}` : undefined);

  const handleCopyContract = () => {
    void navigator.clipboard?.writeText(activeContractId);
    setCopiedContract(true);
    setTimeout(() => setCopiedContract(false), 1600);
  };

  const handleQuickAttackLab = () => {
    setActiveTab('attacks');
    if (stage !== 'launching' && blockedCount < 4) {
      void handleRunAllAttacks();
    }
  };

  const pipelineSteps: PipelineGateItem[] = [
    {
      idx: 1,
      title: 'CAP-84 Margin Custody',
      sub: 'Zero-reserve W… muxed deposits',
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
      idx: 2,
      title: 'CAP-87 PQ Quotes',
      sub: '3,309B ML-DSA-65 · Quote Tree',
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
      idx: 3,
      title: 'BN254 Groth16 Settle',
      sub: '22,145 constraints · 12 inputs',
      done: stage === 'reference' || ['settled', 'withdrawn'].includes(stage),
      running: runningStep === 3,
      active: !busy && stage === 'quoted',
      metric:
        telemetry.settleCpu !== null
          ? `${telemetry.proveMs ?? referenceReceipt.telemetry.proveMs}ms · ${(telemetry.settleCpu / 1e6).toFixed(1)}M`
          : null,
      link: txUrl(
        session ? session.txHashes.settleRfq : TESTNET_CONFIG.referenceTransactions.settleRfq
      ),
    },
    {
      idx: 4,
      title: 'Post-Quantum Delivery',
      sub: 'ML-DSA-65 exit to CAP-84 M…',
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

  return (
    <div className="min-h-screen text-[#e4e7ec] pb-16">
      {/* QUIET ARCHITECTURAL TOP BAR */}
      <header className="sticky top-0 z-30 border-b border-white/[0.06] bg-[#0a0c10]/85 backdrop-blur-xl">
        <div className="mx-auto max-w-[1256px] px-4 sm:px-6 h-[52px] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="h-6 w-6 rounded-md bg-white/[0.04] border border-white/[0.09] flex items-center justify-center shrink-0">
              <Shield className="h-3.5 w-3.5 text-[#dce1ea]" />
            </div>
            <span className="font-semibold tracking-tight text-[#e6e9ef] text-[14px]">VEIL-30</span>
            <span className="hidden sm:inline text-[#4c5462]">/</span>
            <span className="hidden sm:inline text-xs text-[#838d9c]">Stellar Protocol 30</span>
          </div>

          <div className="flex items-center gap-4 text-xs">
            <div className="hidden md:flex items-center gap-2 text-[#98a1b0] tabular-nums">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400/90" />
              <span className="text-[#7c8594]">XLM/USD</span>
              <span className="font-mono text-[#dce1ea]">${xlmUsdFormatted}</span>
              <span className="text-[#4c5462]">·</span>
              <span className="font-mono text-[#a6aebc]">{fairFormatted} XLM/tUSTB</span>
              {oracleAgeLabel && (
                <>
                  <span className="text-[#4c5462]">·</span>
                  <span
                    className="font-mono text-[#7c8594]"
                    title="Live RedStone Stellar Testnet feed age (Testnet tolerance: 24h; Mainnet: 300s)"
                  >
                    {oracleAgeLabel}
                  </span>
                </>
              )}
              <button
                onClick={() => void refreshOracleAndLedger()}
                disabled={collarLoading}
                title="Refresh live RedStone oracle"
                className="ml-0.5 text-[#7c8594] hover:text-[#e4e7ec] transition"
              >
                <RefreshCw className={`h-3 w-3 ${collarLoading ? 'animate-spin' : ''}`} />
              </button>
            </div>

            <div className="inline-flex items-center rounded-md border border-white/[0.08] bg-[#101319] overflow-hidden font-mono text-[11px]">
              <a
                href={`https://stellar.expert/explorer/testnet/contract/${activeContractId}`}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[#cbd2de] hover:text-[#f1f3f7] transition"
              >
                <span>
                  {activeContractId.slice(0, 6)}…{activeContractId.slice(-4)}
                </span>
                <ExternalLink className="h-3 w-3 text-[#7c8594]" />
              </a>
              <button
                onClick={handleCopyContract}
                title="Copy contract address"
                className="border-l border-white/[0.07] px-2 py-1 text-[#7c8594] hover:text-[#e4e7ec] hover:bg-white/[0.04] transition"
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

      <main className="mx-auto max-w-[1256px] px-4 sm:px-6 pt-8 space-y-6">
        {/* EDITORIAL HERO BAND — NO BOX CLUTTER, 3-SECOND VALUE PROPOSITION */}
        <section className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-5">
          <div className="max-w-[700px]">
            <div className="font-mono text-[11px] uppercase tracking-[0.12em] text-[#7c8594]">
              Post-Quantum Zero-Knowledge Dark Pool · Stellar Testnet
            </div>
            <h1 className="mt-2 text-[24px] sm:text-[29px] font-semibold tracking-[-0.03em] text-[#e6e9ef] leading-[1.18]">
              Clear Tokenized Treasuries.{' '}
              <span className="whitespace-nowrap">Leak Nothing On-Chain.</span>
            </h1>
            <p className="mt-2 text-[14px] text-[#949ca9] leading-relaxed">
              Two institutional desks settle <span className="font-mono text-[#cbd2de]">tUSTB / XLM</span> atomically through native BN254 Groth16 proofs, NIST ML-DSA-65 signatures, zero-reserve <span className="font-mono text-[#cbd2de]">W…</span> accounts, and a live RedStone ±5% collar.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              onClick={() => void handleRunFullDemo()}
              disabled={busy}
              className="veil-btn-primary inline-flex items-center gap-2 rounded-lg px-4 py-2.5 text-[13px] font-medium disabled:opacity-55"
            >
              {busy ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5 fill-current" />
              )}
              {busy ? `Settling (${elapsedSec.toFixed(0)}s)…` : 'Run Live Settlement'}
            </button>

            <button
              onClick={handleQuickAttackLab}
              disabled={stage === 'launching'}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.09] bg-[#131720] px-3.5 py-2.5 text-[13px] font-medium text-[#d5dbe6] hover:bg-[#191e29] hover:text-[#eff2f7] transition active:scale-[0.985] disabled:opacity-45"
            >
              <Zap className="h-3.5 w-3.5 text-emerald-400/85" />
              <span>Test 4 Attacks</span>
              <span className="font-mono text-[11px] text-[#7c8594]">0.4s</span>
            </button>

            <button
              onClick={() => void handleStepByStepLaunch()}
              disabled={busy}
              title="Launch isolated contract and step through each protocol gate manually"
              className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-2 text-[13px] text-[#8d96a6] hover:text-[#e4e7ec] transition disabled:opacity-40"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              <span>Step-by-Step</span>
            </button>
          </div>
        </section>

        {errorBanner && !busy && (
          <div className="veil-enter rounded-xl border border-rose-500/25 bg-rose-500/[0.07] px-4 py-2.5 text-xs font-mono text-rose-300 flex items-center justify-between gap-3">
            <span className="truncate">{errorBanner}</span>
            <button
              onClick={() => setErrorBanner(null)}
              className="text-rose-200 hover:text-white shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* UNDERLINE ARCHITECTURAL TABS (LINEAR / STRIPE STYLE) */}
        <div className="border-b border-white/[0.07] flex items-center justify-between gap-3">
          <nav
            className="flex items-center gap-5 sm:gap-6 -mb-px overflow-x-auto whitespace-nowrap"
            aria-label="Workspace views"
          >
            {[
              { id: 'desk' as const, label: 'Settlement Desk', icon: Layers },
              {
                id: 'attacks' as const,
                label: 'Attack Lab',
                icon: ShieldAlert,
                badge: blockedCount > 0 ? `${blockedCount}/4 Rejected` : '4 Live VM',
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
                  className={`inline-flex items-center gap-2 pb-3 text-[13px] font-medium border-b-2 transition ${
                    active
                      ? 'border-[#cbd2de] text-[#e6e9ef]'
                      : 'border-transparent text-[#838d9c] hover:text-[#cbd2de]'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  <span>{tab.label}</span>
                  {tab.badge && (
                    <span
                      className={`font-mono text-[11px] ${
                        blockedCount === 4 ? 'text-emerald-400' : 'text-[#7c8594]'
                      }`}
                    >
                      {tab.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          <div className="hidden sm:block pb-3 font-mono text-[11px] text-[#7c8594]">
            {stage === 'reference'
              ? 'Zero-Wallet Sandbox · Reference Contract'
              : `Isolated Session · ${activeContractId.slice(0, 8)}…`}
          </div>
        </div>

        {/* TAB 1: UNIFIED 3-COLUMN CLEARING STAGE */}
        {activeTab === 'desk' && (
          <ClearingStage
            stage={stage}
            busy={busy}
            busyMessage={busyMessage}
            progressPct={progressPct}
            elapsedSec={elapsedSec}
            activeContractId={activeContractId}
            collar={collar}
            ledgerCloseSec={ledger?.closeTimeSec}
            buyerBidBps={buyerBidBps}
            sellerAskBps={sellerAskBps}
            orderSizeTustb={orderSizeTustb}
            onBuyerBidChange={setBuyerBidBps}
            onSellerAskChange={setSellerAskBps}
            onOrderSizeChange={setOrderSizeTustb}
            derivedPricing={derivedPricing}
            pipelineSteps={pipelineSteps}
            publicView={publicView}
            privateView={privateView}
            onManualStep2={() => void handleManualStep2()}
            onManualStep3={() => void handleManualStep3()}
            onManualStep4={() => void handleManualStep4()}
            onResetToReference={handleResetToReference}
            onOpenAttackLab={handleQuickAttackLab}
          />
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
          <div className="space-y-5 veil-enter">
            <TelemetryPanel
              stats={telemetry}
              ledger={ledger}
              onDownloadReceipt={handleDownloadReceipt}
            />

            {/* Monolithic Hairline-Divided Transaction Trail */}
            <section className="veil-stage rounded-2xl overflow-hidden">
              <div className="px-5 py-3.5 border-b border-white/[0.06] bg-[#0d1016]/90 flex items-center justify-between">
                <h3 className="text-[14px] font-medium text-[#e4e7ec] tracking-tight">
                  Testnet Transaction Trail
                </h3>
                <span className="font-mono text-[11px] text-[#7c8594]">
                  {logs.length} events · Protocol {ledger?.protocolVersion ?? 30}
                </span>
              </div>
              <div className="divide-y divide-white/[0.05] max-h-72 overflow-y-auto text-xs">
                {logs.map((entry) => (
                  <div
                    key={entry.id}
                    className="px-5 py-3 flex items-center justify-between gap-3 hover:bg-white/[0.02] transition"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <span className="font-mono text-[11px] text-[#6e7785] w-14 shrink-0">
                        {entry.time}
                      </span>
                      <span
                        className={`font-mono text-[11px] font-medium w-36 shrink-0 truncate ${
                          entry.tone === 'ok'
                            ? 'text-emerald-400/90'
                            : entry.tone === 'err'
                              ? 'text-rose-400'
                              : 'text-[#cbd2de]'
                        }`}
                      >
                        {entry.label}
                      </span>
                      <span className="text-[#9ca3b2] truncate">{entry.detail}</span>
                    </div>
                    {entry.txUrl && (
                      <a
                        href={entry.txUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 font-mono text-[11px] text-[#8d96a6] hover:text-[#e4e7ec] transition shrink-0"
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
