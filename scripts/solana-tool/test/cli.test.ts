// The command line with a stub RPC node: sign only by default, --broadcast needs --rpc-url and a
// confirmation, offline signing, --out. No network: the stub records every call instead.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PublicKey, Transaction } from '@solana/web3.js';
import { CONFIRM_MAX_POLLS, CONFIRM_POLL_MS, Deps, Io, run, SignatureStatus, SolanaNode } from '../cli';
import { base58Encode, buildSignedTransfer } from '../sign';

interface VectorKey { name: string; scalar: string; publicKey: string; xrpAddress: string; solanaAddress: string }
const vector: { keys: VectorKey[] } = JSON.parse(
  readFileSync(join(__dirname, '..', '..', 'testdata', 'synthetic-eddsa-vector.json'), 'utf8'),
);
const sender = vector.keys.find(k => k.name === 'sender')!;
const recipient = vector.keys.find(k => k.name === 'recipient')!;

const RPC = 'https://your-node.example/path?api-key=not-a-real-key';
const BLOCKHASH = new PublicKey(Buffer.alloc(32, 7)).toBase58();
const LAST_VALID_BLOCK_HEIGHT = 1000;

const dir = mkdtempSync(join(tmpdir(), 'solana-tool-test-'));
const keyFile = join(dir, 'key.txt');
writeFileSync(keyFile, sender.scalar + '\n', { mode: 0o600 });

/** The signed transfer the tool should produce for 0.001234567 SOL with the fixed blockhash. */
const expected = buildSignedTransfer({
  privateKeyHex: sender.scalar,
  destination: recipient.solanaAddress,
  lamports: 1_234_567,
  recentBlockhash: BLOCKHASH,
});

const CONFIRMED: SignatureStatus = { confirmationStatus: 'confirmed', err: null };
const PROCESSED: SignatureStatus = { confirmationStatus: 'processed', err: null };

/** Returns the values one after another, then keeps returning the last one. */
function sequence<T>(values: T[]): () => T {
  let i = 0;
  return () => values[Math.min(i++, values.length - 1)];
}

function harness(opts: {
  interactive?: boolean;
  confirm?: boolean;
  answers?: string[];
  /** What getSignatureStatus returns, call by call. Default: confirmed at once. */
  statuses?: (SignatureStatus | null | Error)[];
  /** What getBlockHeight returns, call by call. Default: below lastValidBlockHeight. */
  heights?: number[];
} = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const calls: string[] = [];
  const sent: Buffer[] = [];
  const connected: URL[] = [];
  const sleeps: number[] = [];
  const answers = [...(opts.answers ?? [])];
  const nextStatus = sequence(opts.statuses ?? [CONFIRMED]);
  const nextHeight = sequence(opts.heights ?? [LAST_VALID_BLOCK_HEIGHT - 100]);
  const io: Io = {
    interactive: opts.interactive ?? false,
    log: l => out.push(l),
    error: l => err.push(l),
    prompt: q => {
      calls.push(`prompt ${q}`);
      if (/private/i.test(q)) throw new Error('the key must not be asked for with an echoing prompt');
      return answers.shift() ?? '.exit';
    },
    promptSecret: q => {
      calls.push(`promptSecret ${q}`);
      return answers.shift() ?? '.exit';
    },
    confirm: q => {
      calls.push(`confirm ${q}`);
      return opts.confirm ?? false;
    },
  };
  const node: SolanaNode = {
    getLatestBlockhash: async () => {
      calls.push('getLatestBlockhash');
      return { blockhash: BLOCKHASH, lastValidBlockHeight: LAST_VALID_BLOCK_HEIGHT };
    },
    getBalance: async address => {
      calls.push(`getBalance ${address.toBase58()}`);
      return 1_500_000_000;
    },
    sendRawTransaction: async raw => {
      calls.push('sendRawTransaction');
      sent.push(raw);
      return base58Encode(Transaction.from(raw).signature!);
    },
    getSignatureStatus: async signature => {
      calls.push(`getSignatureStatus ${signature}`);
      const status = nextStatus();
      if (status instanceof Error) throw status;
      return status;
    },
    getBlockHeight: async () => {
      calls.push('getBlockHeight');
      return nextHeight();
    },
  };
  const deps: Deps = {
    io,
    connect: url => { connected.push(url); return node; },
    sleep: async ms => { sleeps.push(ms); },
  };
  return { deps, out, err, calls, sent, connected, sleeps, text: () => out.join('\n') };
}

const transfer = ['-F', keyFile, '-d', recipient.solanaAddress, '-m', '0.001234567'];

test('default is sign only: the signed transaction is printed and nothing is sent', async () => {
  const h = harness();
  const code = await run([...transfer, '--rpc-url', RPC], h.deps);
  assert.equal(code, 0, h.err.join('\n'));
  assert.deepEqual(h.calls, ['getLatestBlockhash']);
  assert.equal(h.sent.length, 0);
  const { rawTransaction, signature } = await expected;
  assert.ok(h.out.includes(rawTransaction.toString('base64')));
  assert.match(h.text(), new RegExp(`Transaction signature: ${base58Encode(signature)}`));
  assert.match(h.text(), /Not broadcast/);
  // The API key in the URL is not printed.
  assert.doesNotMatch(h.text() + h.err.join('\n'), /not-a-real-key/);
});

test('--broadcast without --rpc-url is refused before any key is read or anything is signed', async () => {
  for (const extra of [[], ['--blockhash', BLOCKHASH], ['--yes']]) {
    const h = harness({ interactive: true, answers: [sender.scalar] });
    const code = await run([...transfer, '--broadcast', ...extra], h.deps);
    assert.equal(code, 2);
    assert.match(h.err.join('\n'), /--broadcast needs --rpc-url/);
    assert.deepEqual(h.calls, []);
    assert.deepEqual(h.connected, []);
    assert.doesNotMatch(h.text(), /Signed transaction/);
  }
});

test('--broadcast asks for confirmation, and sends nothing when declined', async () => {
  const h = harness({ interactive: true, confirm: false });
  const code = await run([...transfer, '--rpc-url', RPC, '--broadcast'], h.deps);
  assert.equal(code, 0, h.err.join('\n'));
  assert.equal(h.calls.filter(c => c.startsWith('confirm ')).length, 1);
  assert.equal(h.sent.length, 0);
});

test('--broadcast sends the signed bytes once after confirmation and waits for them', async () => {
  const h = harness({ interactive: true, confirm: true });
  const code = await run([...transfer, '--rpc-url', RPC, '--broadcast'], h.deps);
  assert.equal(code, 0, h.err.join('\n'));
  const { rawTransaction, signature } = await expected;
  assert.equal(h.sent.length, 1);
  assert.deepEqual(h.sent[0], rawTransaction);
  assert.ok(h.calls.includes(`getSignatureStatus ${base58Encode(signature)}`));
  assert.match(h.text(), /Transaction confirmed/);
  assert.match(h.text(), new RegExp(`Sent. Transaction signature: ${base58Encode(signature)}`));
  assert.equal(h.connected.length, 1);
  assert.equal(h.connected[0].hostname, 'your-node.example');
});

const broadcast = [...transfer, '--rpc-url', RPC, '--broadcast', '--yes'];

test('confirmation: a transfer confirmed over HTTP after the block height passed is reported as confirmed', async () => {
  // The case @solana/web3.js confirmTransaction got wrong without a WebSocket: the block height
  // passes lastValidBlockHeight while the signature is already confirmed.
  const h = harness({ statuses: [null, null, CONFIRMED], heights: [LAST_VALID_BLOCK_HEIGHT - 1, LAST_VALID_BLOCK_HEIGHT + 1] });
  assert.equal(await run(broadcast, h.deps), 0, h.err.join('\n'));
  assert.equal(h.sent.length, 1);
  assert.match(h.text(), /Transaction confirmed/);
  assert.doesNotMatch(h.err.join('\n'), /expired/);
  assert.deepEqual(h.sleeps, [CONFIRM_POLL_MS]);
});

test('confirmation: finalized counts; processed is not enough and polling goes on past expiry', async () => {
  const fin = harness({ statuses: [{ confirmationStatus: 'finalized', err: null }] });
  assert.equal(await run(broadcast, fin.deps), 0, fin.err.join('\n'));

  const h = harness({ statuses: [PROCESSED, PROCESSED, PROCESSED, CONFIRMED], heights: [LAST_VALID_BLOCK_HEIGHT + 5] });
  assert.equal(await run(broadcast, h.deps), 0, h.err.join('\n'));
  assert.match(h.text(), /Transaction confirmed/);
  assert.equal(h.sent.length, 1);
});

test('confirmation: a blockhash that expired with the signature unknown is reported, with a warning to check first', async () => {
  const h = harness({ statuses: [null], heights: [LAST_VALID_BLOCK_HEIGHT - 1, LAST_VALID_BLOCK_HEIGHT, LAST_VALID_BLOCK_HEIGHT + 1] });
  assert.equal(await run(broadcast, h.deps), 1);
  const { signature } = await expected;
  const errors = h.err.join('\n');
  assert.match(errors, /blockhash expired/);
  assert.match(errors, new RegExp(`Check signature ${base58Encode(signature)} on a Solana explorer before you sign and send again`));
  assert.doesNotMatch(h.text(), /Transaction confirmed/);
  assert.equal(h.sent.length, 1);
  // Expiry is reported only after a status check that follows the block height passing.
  assert.deepEqual(h.calls.slice(-2), ['getBlockHeight', `getSignatureStatus ${base58Encode(signature)}`]);
  assert.equal(h.calls.filter(c => c === 'getBlockHeight').length, 3);
});

test('confirmation: a failed transaction exits with 1', async () => {
  const h = harness({ statuses: [{ confirmationStatus: 'confirmed', err: { InstructionError: [0, 'Custom'] } }] });
  assert.equal(await run(broadcast, h.deps), 1);
  assert.match(h.err.join('\n'), /Transaction failed: .*InstructionError/);
});

test('confirmation: a node that never answers in time or fails gives up with the same warning', async () => {
  const stuck = harness({ statuses: [null], heights: [LAST_VALID_BLOCK_HEIGHT] });
  assert.equal(await run(broadcast, stuck.deps), 1);
  assert.match(stuck.err.join('\n'), /did not report the transaction as confirmed in time/);
  assert.match(stuck.err.join('\n'), /on a Solana explorer before you sign and send again/);
  assert.equal(stuck.sleeps.length, CONFIRM_MAX_POLLS - 1);
  assert.equal(stuck.sent.length, 1);

  const failing = harness({ statuses: [new Error('fetch failed')] });
  assert.equal(await run(broadcast, failing.deps), 1);
  assert.match(failing.err.join('\n'), /fetch failed/);
  assert.match(failing.err.join('\n'), /may still be confirmed.*on a Solana explorer/);
  assert.equal(failing.sent.length, 1);
});

test('--broadcast --yes skips the prompt; without a terminal --broadcast needs --yes', async () => {
  const yes = harness({ interactive: false });
  assert.equal(await run([...transfer, '--rpc-url', RPC, '--broadcast', '--yes'], yes.deps), 0, yes.err.join('\n'));
  assert.equal(yes.sent.length, 1);
  assert.equal(yes.calls.filter(c => c.startsWith('confirm ')).length, 0);

  const no = harness({ interactive: false });
  assert.equal(await run([...transfer, '--rpc-url', RPC, '--broadcast'], no.deps), 2);
  assert.match(no.err.join('\n'), /needs --yes/);
  assert.deepEqual(no.calls, []);
});

test('offline: without --rpc-url the given blockhash is used and no node is created', async () => {
  const h = harness();
  const code = await run([...transfer, '--blockhash', BLOCKHASH], h.deps);
  assert.equal(code, 0, h.err.join('\n'));
  assert.deepEqual(h.connected, []);
  assert.ok(h.out.includes((await expected).rawTransaction.toString('base64')));
});

test('offline without --blockhash and without a terminal is refused', async () => {
  const h = harness();
  assert.equal(await run(transfer, h.deps), 2);
  assert.match(h.err.join('\n'), /pass --blockhash/);
});

test('interactive: the key is asked for at the hidden prompt, then the missing values', async () => {
  const h = harness({ interactive: true, answers: [sender.scalar, recipient.solanaAddress, '0.001234567', BLOCKHASH] });
  const code = await run([], h.deps);
  assert.equal(code, 0, h.err.join('\n'));
  assert.match(h.calls[0], /^promptSecret /);
  assert.ok(h.out.includes((await expected).rawTransaction.toString('base64')));
});

test('--out writes the signed transaction to a new file with mode 600 and never overwrites', async () => {
  const file = join(dir, 'signed.b64');
  const h = harness();
  assert.equal(await run([...transfer, '--blockhash', BLOCKHASH, '--out', file], h.deps), 0, h.err.join('\n'));
  assert.equal(readFileSync(file, 'utf8'), (await expected).rawTransaction.toString('base64') + '\n');
  if (process.platform !== 'win32') assert.equal(statSync(file).mode & 0o777, 0o600);

  const again = harness();
  assert.equal(await run([...transfer, '--blockhash', BLOCKHASH, '--out', file], again.deps), 2);
  assert.match(again.err.join('\n'), /already exists/);
});

test('--check-balance needs --rpc-url and reads the balance without signing', async () => {
  const none = harness();
  assert.equal(await run(['-c', '-a', recipient.solanaAddress], none.deps), 2);

  const h = harness();
  assert.equal(await run(['-c', '-a', recipient.solanaAddress, '--rpc-url', RPC], h.deps), 0, h.err.join('\n'));
  assert.deepEqual(h.calls, [`getBalance ${recipient.solanaAddress}`]);
  assert.match(h.text(), /: 1\.5 SOL/);
});

test('a value on a switch is refused before connecting or signing, without echoing it', async () => {
  // "--broadcast=false --yes=false" used to set both switches; a run without a terminal then sent.
  const cases = [
    ['--broadcast=false', '--yes=false'],
    ['--broadcast=false'],
    ['--broadcast', '--yes=false'],
    ['--broadcast=true', '--yes'],
    ['--broadcast=', '--yes'],
    ['-b=x', '-y'],
    ['--broadcast', '-y=no'],
    ['--check-balance=no'],
    ['-c=1'],
    ['--help=please'],
  ];
  for (const extra of cases) {
    for (const interactive of [false, true]) {
      const h = harness({ interactive, confirm: true });
      assert.equal(await run([...[...transfer, '--rpc-url', RPC], ...extra], h.deps), 2, extra.join(' '));
      assert.deepEqual(h.connected, [], extra.join(' '));
      assert.deepEqual(h.calls, [], extra.join(' '));
      assert.doesNotMatch(h.text(), /Signed transaction/);
      // The whole message is the option name and fixed text, so no value is echoed.
      assert.match(h.err.join('\n'), /^Error: -{1,2}[a-z-]+ takes no value: write it on its own\.$/, extra.join(' '));
    }
  }
});

test('other spellings of the switches cannot turn broadcasting on or off', async () => {
  for (const extra of [['--no-broadcast'], ['--broadcast', '--no-yes'], ['-by'], ['--Broadcast', '--yes'], ['--', '--broadcast']]) {
    const h = harness({ interactive: false });
    assert.equal(await run([...[...transfer, '--rpc-url', RPC], ...extra], h.deps), 2, extra.join(' '));
    assert.deepEqual(h.connected, [], extra.join(' '));
    assert.deepEqual(h.calls, [], extra.join(' '));
  }
  // Repeating a switch changes nothing: still sign only unless --broadcast, still needs --yes.
  const twice = harness({ interactive: false });
  assert.equal(await run([...[...transfer, '--rpc-url', RPC], '--broadcast', '--broadcast'], twice.deps), 2);
  assert.match(twice.err.join('\n'), /needs --yes/);
  assert.deepEqual(twice.calls, []);
});

test('a value written as --option=value is refused, and a stray argument is not echoed', async () => {
  for (const argv of [['--rpc-url=' + RPC], ['--amount=1'], ['-d=x'], ['--out=file']]) {
    const h = harness();
    assert.equal(await run(argv, h.deps), 2, argv.join(' '));
    assert.deepEqual(h.connected, []);
    assert.match(h.err.join('\n'), /not -{1,2}[a-z-]+=<value>/);
    assert.doesNotMatch(h.err.join('\n'), /not-a-real-key|file|=1/);
  }
  for (const stray of [sender.scalar, '-' + sender.scalar, '-' + sender.scalar + '=x']) {
    const h = harness();
    assert.equal(await run([stray], h.deps), 2);
    assert.doesNotMatch(h.err.join('\n'), new RegExp(sender.scalar));
  }
});

test('removed and unknown options are refused without echoing a value', async () => {
  for (const argv of [['--network', 'mainnet'], ['-n', 'devnet'], ['--offline'], ['--confirm'], ['--last-valid-block-height', '5'], ['--bogus']]) {
    const h = harness();
    assert.equal(await run(argv, h.deps), 2, argv.join(' '));
    assert.equal(h.calls.length, 0);
  }
  const h = harness();
  assert.equal(await run(['--private-key=' + sender.scalar], h.deps), 2);
  assert.doesNotMatch(h.err.join('\n'), new RegExp(sender.scalar));
});

test('bad --rpc-url values are refused before anything else', async () => {
  for (const url of ['http://your-node.example', 'http://localhost.evil.example', 'https://user:pass@your-node.example']) {
    const h = harness();
    assert.equal(await run([...transfer, '--rpc-url', url], h.deps), 2, url);
    assert.deepEqual(h.connected, []);
  }
});

test('base58 encoding matches @solana/web3.js', () => {
  for (const k of vector.keys) {
    const bytes = Buffer.from(k.publicKey, 'hex');
    assert.equal(base58Encode(bytes), new PublicKey(bytes).toBase58());
  }
  assert.equal(base58Encode(Buffer.alloc(32)), new PublicKey(Buffer.alloc(32)).toBase58());
  assert.equal(base58Encode(Buffer.from([0, 0, 1])), '112');
});
