import fs from 'node:fs';
import path from 'node:path';
import {
  Address,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';

const RPC_URL = 'https://soroban-testnet.stellar.org';
const FRIENDBOT_URL = 'https://friendbot.stellar.org';
const GATE_CONTRACT_ID = 'CBLFDJ4DGZEVWPEB5BYDFGZO5HJFE63KPRJXYCWWGNMTUHYQJ6BU4K5G';
const REDSTONE_ORACLE_ID = 'CBIHT4HVRIT5OMVLSXZ44J2ZAXYBDDGOSCN3LTN2DOC6SWHDS5IP6BK3';
const GATE4A_TX_HASH = '21de97a6c92ba6f1e95f80c0978d020594c0f970a57ae013a42f7a58b83af45d';

const server = new rpc.Server(RPC_URL);

function extractCpuAndMem(sim) {
  const td = sim.transactionData?.build?.();
  let instructions = null;
  let readBytes = null;
  let writeBytes = null;
  if (td) {
    const res = typeof td.resources === 'function' ? td.resources() : td.resources;
    if (res) {
      const getVal = (k) => (typeof res[k] === 'function' ? res[k]() : res[k]);
      instructions = Number(getVal('instructions') ?? 0);
      readBytes = Number(getVal('diskReadBytes') ?? getVal('readBytes') ?? 0);
      writeBytes = Number(getVal('writeBytes') ?? 0);
    }
  }
  return { instructions, readBytes, writeBytes, minResourceFee: sim.minResourceFee };
}

function parseContractEvents(txResp) {
  const raw = txResp.events?.contractEventsXdr || [];
  const flat = raw.flat ? raw.flat(3) : raw;
  const found = [];
  for (const ev of flat) {
    // In stellar-sdk v17, XDR objects are plain JS structs: ev.body.value.topics / ev.body.value.data
    // Convert each ScVal or read directly via xdr.ContractEvent
    const v0 = ev?.body?.value || ev?.body?.v0 || (typeof ev?.body === 'function' ? ev.body().v0() : null);
    if (!v0) continue;
    const topicsRaw = Array.isArray(v0.topics) ? v0.topics : (typeof v0.topics === 'function' ? v0.topics() : []);
    const dataRaw = typeof v0.data === 'function' ? v0.data() : v0.data;
    const decode = (v) => {
      try {
        return scValToNative(v);
      } catch {
        return v;
      }
    };
    const topics = topicsRaw.map((t) => {
      const dec = decode(t);
      return dec !== null && dec !== undefined ? dec : t;
    });
    const data = decode(dataRaw) ?? dataRaw;
    found.push({ topics, data });
  }
  return found;
}

async function main() {
  console.log('=== Verifying Gate 4a CAP-84 to_muxed_id event on-chain ===');
  const gate4aTx = await server.getTransaction(GATE4A_TX_HASH);
  const events = parseContractEvents(gate4aTx);
  console.log(
    'Decoded contract events:',
    JSON.stringify(events, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2)
  );

  const muxedEvent = events.find(
    (e) => e.topics[0] === 'transfer' && e.data && typeof e.data === 'object' && 'to_muxed_id' in e.data
  );
  if (!muxedEvent || BigInt(muxedEvent.data.to_muxed_id) !== 1001n) {
    throw new Error('CAP-84 to_muxed_id=1001 event not found!');
  }
  console.log('Gate 4a CAP-84 EVENT VERIFIED:', {
    topics: muxedEvent.topics,
    amount: muxedEvent.data.amount.toString(),
    to_muxed_id: muxedEvent.data.to_muxed_id.toString(),
  });

  console.log('\n=== Gate 4b: RedStone Live Oracle Cross-Contract Read ===');
  const runner = Keypair.random();
  const fb = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(runner.publicKey())}`);
  if (!fb.ok) throw new Error(`Friendbot failed: ${fb.status}`);

  const account = await server.getAccount(runner.publicKey());
  const contract = new Contract(GATE_CONTRACT_ID);
  const tx = new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      contract.call(
        'read_redstone_price',
        Address.fromString(REDSTONE_ORACLE_ID).toScVal(),
        nativeToScVal('XLM', { type: 'string' })
      )
    )
    .setTimeout(60)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Gate 4b simulation failed: ${sim.error}`);
  }
  const metrics = extractCpuAndMem(sim);
  const prepared = rpc.assembleTransaction(tx, sim).build();
  prepared.sign(runner);

  const sendResp = await server.sendTransaction(prepared);
  if (sendResp.status === 'ERROR') {
    throw new Error(`Gate 4b sendTransaction ERROR: ${JSON.stringify(sendResp)}`);
  }

  let txResp;
  for (let i = 0; i < 40; i++) {
    txResp = await server.getTransaction(sendResp.hash);
    if (txResp.status !== rpc.Api.GetTransactionStatus.NOT_FOUND) break;
    await new Promise((r) => setTimeout(r, 1500));
  }
  if (!txResp || txResp.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    throw new Error(`Gate 4b tx failed: ${txResp?.status}`);
  }
  const retval = scValToNative(txResp.returnValue);
  const priceData = {
    price: retval.price.toString(),
    priceUsd: Number(retval.price) / 1e8,
    package_timestamp: retval.package_timestamp.toString(),
    write_timestamp: retval.write_timestamp.toString(),
  };
  console.log(
    'Gate 4b REDSTONE LIVE ORACLE PASS:',
    priceData,
    `https://stellar.expert/explorer/testnet/tx/${sendResp.hash}`,
    metrics
  );

  // Write consolidated Gate 1-4 report
  const report = {
    timestamp: new Date().toISOString(),
    network: 'Stellar Testnet (Protocol 30 Bell)',
    probeContractId: GATE_CONTRACT_ID,
    deployTxHash: '4d78d76b7dae18fc4d3c08e650d24e509757805503f21a1adba0467c5a9e743d',
    gates: {
      gate1_liveness: {
        status: 'PASS',
        txHash: '01b2e7e1142b5fde99653be4520f85b24f3810ae0b56bc77277739b29fcfb5eb',
        explorerUrl: 'https://stellar.expert/explorer/testnet/tx/01b2e7e1142b5fde99653be4520f85b24f3810ae0b56bc77277739b29fcfb5eb',
        cpuInstructions: 554545,
      },
      gate2_bn254_groth16: {
        status: 'PASS',
        txHash: '799d89d0ae50ee4c3febbfbe2678f4731ff2f7cbf3678cbbe9a2c89954292940',
        explorerUrl: 'https://stellar.expert/explorer/testnet/tx/799d89d0ae50ee4c3febbfbe2678f4731ff2f7cbf3678cbbe9a2c89954292940',
        proveMs: 269,
        cpuInstructions: 27655207,
        tamperPublicSignalRejected: 'HostError: Error(Contract, #2)',
        tamper1BitProofRejected: 'HostError: Error(Crypto, InvalidInput)',
      },
      gate3a_cap75_poseidon: {
        status: 'PASS',
        txHash: 'de38589e882937b447617d128e73531d44c54d118e46d4468d0d846a32d27a12',
        explorerUrl: 'https://stellar.expert/explorer/testnet/tx/de38589e882937b447617d128e73531d44c54d118e46d4468d0d846a32d27a12',
        exactMatchHash: '18468669116006683906965030978531833489306188354710153660651884946638523706125',
        cpuInstructions: 3268363,
      },
      gate3b_cap87_mldsa65: {
        status: 'PASS',
        txHash: 'e4e0c45b3aaf68f1de24c29f2f182aa4c504363ca1428cee4fcaae8ebd06d6e7',
        explorerUrl: 'https://stellar.expert/explorer/testnet/tx/e4e0c45b3aaf68f1de24c29f2f182aa4c504363ca1428cee4fcaae8ebd06d6e7',
        signMs: 16,
        publicKeyBytes: 1952,
        signatureBytes: 3309,
        cpuInstructions: 3359230,
        tamper1BitSigRejected: 'HostError: Error(Crypto, InvalidInput)',
        tamperWrongContextRejected: 'HostError: Error(Crypto, InvalidInput)',
      },
      gate4a_cap84_muxed: {
        status: 'PASS',
        txHash: GATE4A_TX_HASH,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${GATE4A_TX_HASH}`,
        muxedAddress: 'WBLFDJ4DGZEVWPEB5BYDFGZO5HJFE63KPRJXYCWWGNMTUHYQJ6BU4AAAAAAAAAAD5EAI6',
        deskId: '1001',
        cpuInstructions: 821287,
        verifiedEvent: {
          topics: muxedEvent.topics,
          amount: muxedEvent.data.amount.toString(),
          to_muxed_id: muxedEvent.data.to_muxed_id.toString(),
        },
      },
      gate4b_redstone_oracle: {
        status: 'PASS',
        oracleId: REDSTONE_ORACLE_ID,
        feedId: 'XLM',
        txHash: sendResp.hash,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sendResp.hash}`,
        ledger: txResp.ledger,
        cpuInstructions: metrics.instructions,
        priceData,
      },
    },
  };

  const outPath = path.resolve('scripts/phase0/gate-report.json');
  fs.writeFileSync(outPath, JSON.stringify(report, null, 2), 'utf8');
  console.log(`\n=== ALL 4 GATES 100% GREEN! Report saved to ${outPath} ===`);
}

main().catch((err) => {
  console.error('GATE 4 FINISH FAILED:', err);
  process.exit(1);
});
