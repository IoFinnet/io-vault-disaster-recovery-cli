// The real @solana/web3.js client from node.ts against a local HTTP-only JSON-RPC stub, the way many
// providers are: no WebSocket. Nothing leaves 127.0.0.1. Checks that a sent transfer is confirmed over
// HTTP alone, and that expiry is reported only when the node really does not know the signature.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PublicKey, Transaction } from '@solana/web3.js';
import { Deps, Io, run } from '../cli';
import { connect } from '../node';
import { base58Encode } from '../sign';

interface VectorKey { name: string; scalar: string; solanaAddress: string }
const vector: { keys: VectorKey[] } = JSON.parse(
  readFileSync(join(__dirname, '..', '..', 'testdata', 'synthetic-eddsa-vector.json'), 'utf8'),
);
const sender = vector.keys.find(k => k.name === 'sender')!;
const recipient = vector.keys.find(k => k.name === 'recipient')!;

const BLOCKHASH = new PublicKey(Buffer.alloc(32, 9)).toBase58();
const LAST_VALID_BLOCK_HEIGHT = 5000;

const dir = mkdtempSync(join(tmpdir(), 'solana-tool-node-test-'));
const keyFile = join(dir, 'key.txt');
writeFileSync(keyFile, sender.scalar + '\n', { mode: 0o600 });

interface Stub {
  url: string;
  methods: string[];
  /** WebSocket upgrade requests seen on the RPC port or the port after it (web3.js's default). */
  upgrades: string[];
  close(): Promise<void>;
}

function listen(server: Server, port: number): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve((server.address() as AddressInfo).port));
  });
}

async function body(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * A JSON-RPC node over HTTP only. confirmedAfter: how many getSignatureStatuses calls return null
 * before the signature is reported confirmed (Infinity: never). The block height is already past
 * lastValidBlockHeight, so any wait that does not ask over HTTP sees an expired blockhash.
 */
async function startStub(confirmedAfter: number): Promise<Stub> {
  const methods: string[] = [];
  const upgrades: string[] = [];
  let statusCalls = 0;
  const handle = (method: string, params: unknown[]): unknown => {
    switch (method) {
      case 'getLatestBlockhash':
        return { context: { slot: 1 }, value: { blockhash: BLOCKHASH, lastValidBlockHeight: LAST_VALID_BLOCK_HEIGHT } };
      case 'sendTransaction': {
        const tx = Transaction.from(Buffer.from(params[0] as string, 'base64'));
        return base58Encode(tx.signature!);
      }
      case 'getSignatureStatuses': {
        const confirmed = statusCalls++ >= confirmedAfter;
        const value = confirmed ? { slot: 2, confirmations: null, err: null, confirmationStatus: 'confirmed' } : null;
        return { context: { slot: 2 }, value: [value] };
      }
      case 'getBlockHeight':
        return LAST_VALID_BLOCK_HEIGHT + 1;
      default:
        throw new Error(`unexpected method ${method}`);
    }
  };
  const rpc = createServer(async (req, res) => {
    const request = JSON.parse(await body(req)) as { id: unknown; method: string; params: unknown[] };
    methods.push(request.method);
    res.setHeader('content-type', 'application/json');
    try {
      res.end(JSON.stringify({ jsonrpc: '2.0', id: request.id, result: handle(request.method, request.params) }));
    } catch (e) {
      res.end(JSON.stringify({ jsonrpc: '2.0', id: request.id, error: { code: -32601, message: String(e) } }));
    }
  });
  rpc.on('upgrade', (req, socket) => { upgrades.push(`rpc ${req.url}`); socket.destroy(); });
  const port = await listen(rpc, 0);

  // web3.js derives its WebSocket URL as the RPC port + 1. Listen there too, if it is free, so an
  // attempt to open a subscription would be seen rather than silently refused.
  const ws = createServer((_req, res) => res.end());
  ws.on('upgrade', (req, socket) => { upgrades.push(`ws ${req.url}`); socket.destroy(); });
  const wsListening = await listen(ws, port + 1).then(() => true, () => false);

  return {
    url: `http://127.0.0.1:${port}`,
    methods,
    upgrades,
    close: async () => {
      rpc.closeAllConnections();
      await new Promise(resolve => rpc.close(resolve));
      if (wsListening) {
        ws.closeAllConnections();
        await new Promise(resolve => ws.close(resolve));
      }
    },
  };
}

function harness() {
  const out: string[] = [];
  const err: string[] = [];
  const io: Io = {
    interactive: false,
    log: l => out.push(l),
    error: l => err.push(l),
    prompt: () => { throw new Error('no prompts in this test'); },
    promptSecret: () => { throw new Error('no prompts in this test'); },
    confirm: () => { throw new Error('no prompts in this test'); },
  };
  const deps: Deps = { io, connect, sleep: async () => undefined };
  return { deps, out, err };
}

const transfer = (url: string) =>
  ['-F', keyFile, '-d', recipient.solanaAddress, '-m', '0.01', '--rpc-url', url, '--broadcast', '--yes'];

test('HTTP-only node: a transfer the node confirms is reported as confirmed, with no WebSocket', async () => {
  const stub = await startStub(1);
  try {
    const h = harness();
    const code = await run(transfer(stub.url), h.deps);
    assert.equal(code, 0, h.err.join('\n'));
    assert.match(h.out.join('\n'), /Transaction confirmed/);
    assert.equal(stub.methods.filter(m => m === 'sendTransaction').length, 1);
    assert.ok(stub.methods.includes('getSignatureStatuses'));
    assert.deepEqual(stub.upgrades, []);
  } finally {
    await stub.close();
  }
});

test('HTTP-only node: a transfer the node never saw is reported as expired, with the explorer warning', async () => {
  const stub = await startStub(Infinity);
  try {
    const h = harness();
    const code = await run(transfer(stub.url), h.deps);
    assert.equal(code, 1);
    assert.match(h.err.join('\n'), /blockhash expired/);
    assert.match(h.err.join('\n'), /on a Solana explorer before you sign and send again/);
    assert.equal(stub.methods.filter(m => m === 'sendTransaction').length, 1);
    assert.deepEqual(stub.methods.slice(-2), ['getBlockHeight', 'getSignatureStatuses']);
    assert.deepEqual(stub.upgrades, []);
  } finally {
    await stub.close();
  }
});
