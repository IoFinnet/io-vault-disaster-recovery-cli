// The command line with a stub XRPL node: sign only by default, --broadcast needs --rpc-url and a
// confirmation, offline signing, --out. No network: the stub records every call instead.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Client, Transaction } from 'xrpl';
import { type Deps, type Io, run, type XrplNode } from '../cli.js';

interface VectorKey { name: string; scalar: string; publicKey: string; xrpAddress: string; solanaAddress: string }
const vector: { keys: VectorKey[] } = JSON.parse(
  readFileSync(new URL('../../testdata/synthetic-eddsa-vector.json', import.meta.url), 'utf8'),
);
const sender = vector.keys.find(k => k.name === 'sender')!;
const recipient = vector.keys.find(k => k.name === 'recipient')!;

const RPC = 'wss://your-node.example/path?api-key=not-a-real-key';

// The known answer from test/sign.test.ts: 12.5 XRP, Sequence 7, Fee 12, LastLedgerSequence 1007.
const EXPECTED_TX_BLOB =
  '12000022000000002400000007201B000003EF614000000000BEBC2068400000000000000C' +
  '7321ED80334024B705B5FD76B1BCE1B26D96234AB7B2D989987895FA72C43B3E5C5F85' +
  '7440EF8A73A5EB96F08FF14B64B0BF375D13383AA2B3089CDF6F8A41479E8B16423D' +
  '0550CC73C359C2026CEF1F55B04E7838A27F68FC103B88BBF95F4B191A87A603' +
  '811406E6FFB2C72DD1FC7C821264F29517C828E3DE29' +
  '8314C0460B89D6B89D2B27B6248C516A5B06D5ACD35B';
const EXPECTED_HASH = '03995D23BF043CACD96B2842121F2E0CDE46A2E576F0D60321AA30CEE6A5719C';

const dir = mkdtempSync(join(tmpdir(), 'xrpl-tool-test-'));
const keyFile = join(dir, 'key.txt');
writeFileSync(keyFile, sender.scalar + '\n', { mode: 0o600 });

function harness(opts: { interactive?: boolean; confirm?: boolean; answers?: string[]; engineResult?: string } = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const calls: string[] = [];
  const submitted: string[] = [];
  const connected: URL[] = [];
  const answers = [...(opts.answers ?? [])];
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
  const node: XrplNode = {
    autofill: (async (tx: Transaction) => {
      calls.push('autofill');
      return {
        Fee: '12',
        Sequence: 7,
        LastLedgerSequence: 90_000_020,
        Flags: 0,
        ...tx,
      };
    }) as Client['autofill'],
    getBalanceDrops: async address => {
      calls.push(`getBalanceDrops ${address}`);
      return '25500000';
    },
    submit: async blob => {
      calls.push('submit');
      submitted.push(blob);
      const engineResult = opts.engineResult ?? 'tesSUCCESS';
      return { engineResult, engineResultMessage: 'stub' };
    },
    disconnect: async () => {
      calls.push('disconnect');
    },
  };
  const deps: Deps = { io, connect: async url => { connected.push(url); return node; } };
  return { deps, out, err, calls, submitted, connected, text: () => out.join('\n') };
}

const payment = ['-k', sender.publicKey, '-F', keyFile, '-d', recipient.xrpAddress, '-m', '12.5'];
const offline = ['-s', '7', '-l', '1007'];
// With LastLedgerSequence given, the stub node fills in Fee 12 and Sequence 7: the known answer.
const knownAnswerOnline = [...payment, '-l', '1007'];

test('default is sign only: the signed blob and hash are printed and nothing is submitted', async () => {
  const h = harness();
  const code = await run([...knownAnswerOnline, '--rpc-url', RPC], h.deps);
  assert.equal(code, 0, h.err.join('\n'));
  assert.deepEqual(h.calls, ['autofill', 'disconnect']);
  assert.equal(h.submitted.length, 0);
  assert.ok(h.out.includes(EXPECTED_TX_BLOB));
  assert.match(h.text(), new RegExp(`Transaction hash: ${EXPECTED_HASH}`));
  assert.match(h.text(), /Not broadcast/);
  assert.doesNotMatch(h.text() + h.err.join('\n'), /not-a-real-key/);
});

test('--broadcast without --rpc-url is refused before any key is read or anything is signed', async () => {
  for (const extra of [[], offline, ['--yes']]) {
    const h = harness({ interactive: true, answers: [sender.scalar] });
    const code = await run([...payment, '--broadcast', ...extra], h.deps);
    assert.equal(code, 2);
    assert.match(h.err.join('\n'), /--broadcast needs --rpc-url/);
    assert.deepEqual(h.calls, []);
    assert.deepEqual(h.connected, []);
    assert.doesNotMatch(h.text(), /Signed transaction/);
  }
});

test('--broadcast asks for confirmation, and submits nothing when declined', async () => {
  const h = harness({ interactive: true, confirm: false });
  assert.equal(await run([...payment, '--rpc-url', RPC, '--broadcast'], h.deps), 0, h.err.join('\n'));
  assert.equal(h.calls.filter(c => c.startsWith('confirm ')).length, 1);
  assert.equal(h.submitted.length, 0);
});

test('the autofilled LastLedgerSequence is extended by 3,600 ledgers', async () => {
  const h = harness();
  assert.equal(await run([...payment, '--rpc-url', RPC], h.deps), 0, h.err.join('\n'));
  // 90,000,020 from the stub node plus 3,600, written out rather than taken from sign.ts.
  assert.match(h.text(), /LastLedgerSequence: 90003620\b/);
  assert.ok(!h.out.includes(EXPECTED_TX_BLOB));
});

test('--broadcast submits the signed blob once after confirmation', async () => {
  const h = harness({ interactive: true, confirm: true });
  assert.equal(await run([...knownAnswerOnline, '--rpc-url', RPC, '--broadcast'], h.deps), 0, h.err.join('\n'));
  assert.deepEqual(h.submitted, [EXPECTED_TX_BLOB]);
  assert.equal(h.connected.length, 1);
  assert.equal(h.connected[0].hostname, 'your-node.example');
  assert.equal(h.calls.at(-1), 'disconnect');
});

test('a submit result other than tesSUCCESS or terQUEUED exits with 1', async () => {
  const h = harness({ engineResult: 'tecUNFUNDED_PAYMENT' });
  assert.equal(await run([...payment, '--rpc-url', RPC, '--broadcast', '--yes'], h.deps), 1);
  assert.equal(h.submitted.length, 1);
});

test('--broadcast --yes skips the prompt; without a terminal --broadcast needs --yes', async () => {
  const yes = harness();
  assert.equal(await run([...payment, '--rpc-url', RPC, '--broadcast', '--yes'], yes.deps), 0, yes.err.join('\n'));
  assert.equal(yes.submitted.length, 1);
  assert.equal(yes.calls.filter(c => c.startsWith('confirm ')).length, 0);

  const no = harness();
  assert.equal(await run([...payment, '--rpc-url', RPC, '--broadcast'], no.deps), 2);
  assert.match(no.err.join('\n'), /needs --yes/);
  assert.deepEqual(no.calls, []);
});

test('offline: without --rpc-url the given Sequence and LastLedgerSequence are used, default Fee 12', async () => {
  const h = harness();
  assert.equal(await run([...payment, ...offline], h.deps), 0, h.err.join('\n'));
  assert.deepEqual(h.connected, []);
  assert.ok(h.out.includes(EXPECTED_TX_BLOB));
});

test('offline without Sequence or LastLedgerSequence and without a terminal is refused', async () => {
  for (const extra of [[], ['-s', '7'], ['-l', '1007']]) {
    const h = harness();
    assert.equal(await run([...payment, ...extra], h.deps), 2);
    assert.match(h.err.join('\n'), /--sequence and --last-ledger-sequence/);
  }
});

test('values given with --rpc-url are used as given; only the rest is autofilled', async () => {
  const h = harness();
  assert.equal(await run([...payment, '--rpc-url', RPC, '-l', '2000', '-f', '15'], h.deps), 0, h.err.join('\n'));
  assert.match(h.text(), /LastLedgerSequence: 2000\b/);
  assert.match(h.text(), /Fee: +15 drops/);
  assert.match(h.text(), /Sequence: +7\b/);
});

test('interactive: the public key, then the private key at the hidden prompt, then the missing values', async () => {
  const h = harness({ interactive: true, answers: [sender.publicKey, sender.scalar, recipient.xrpAddress, '12.5', '7', '1007'] });
  assert.equal(await run([], h.deps), 0, h.err.join('\n'));
  assert.match(h.calls[1], /^promptSecret /);
  assert.ok(h.out.includes(EXPECTED_TX_BLOB));
});

test('a private key that does not belong to --public-key is refused before signing', async () => {
  const other = join(dir, 'other-key.txt');
  writeFileSync(other, recipient.scalar, { mode: 0o600 });
  const h = harness();
  assert.equal(await run(['-k', sender.publicKey, '-F', other, '-d', recipient.xrpAddress, '-m', '1', ...offline], h.deps), 2);
  assert.match(h.err.join('\n'), /does not belong/);
});

test('--out writes the signed blob to a new file with mode 600 and never overwrites', async () => {
  const file = join(dir, 'signed.hex');
  const h = harness();
  assert.equal(await run([...payment, ...offline, '--out', file], h.deps), 0, h.err.join('\n'));
  assert.equal(readFileSync(file, 'utf8'), EXPECTED_TX_BLOB + '\n');
  if (process.platform !== 'win32') assert.equal(statSync(file).mode & 0o777, 0o600);

  const again = harness();
  assert.equal(await run([...payment, ...offline, '--out', file], again.deps), 2);
  assert.match(again.err.join('\n'), /already exists/);
});

test('--check-balance needs --rpc-url and reads the balance without signing', async () => {
  const none = harness();
  assert.equal(await run(['-c', '-a', recipient.xrpAddress], none.deps), 2);

  const h = harness();
  assert.equal(await run(['-c', '-a', recipient.xrpAddress, '--rpc-url', RPC], h.deps), 0, h.err.join('\n'));
  assert.deepEqual(h.calls, [`getBalanceDrops ${recipient.xrpAddress}`, 'disconnect']);
  assert.match(h.text(), /: 25\.5 XRP/);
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
      assert.equal(await run([...[...payment, '--rpc-url', RPC], ...extra], h.deps), 2, extra.join(' '));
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
    assert.equal(await run([...[...payment, '--rpc-url', RPC], ...extra], h.deps), 2, extra.join(' '));
    assert.deepEqual(h.connected, [], extra.join(' '));
    assert.deepEqual(h.calls, [], extra.join(' '));
  }
  // Repeating a switch changes nothing: still sign only unless --broadcast, still needs --yes.
  const twice = harness({ interactive: false });
  assert.equal(await run([...[...payment, '--rpc-url', RPC], '--broadcast', '--broadcast'], twice.deps), 2);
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
  for (const argv of [['--network', 'mainnet'], ['-n', 'testnet'], ['--offline'], ['--confirm'], ['--bogus']]) {
    const h = harness();
    assert.equal(await run(argv, h.deps), 2, argv.join(' '));
    assert.equal(h.calls.length, 0);
  }
  const h = harness();
  assert.equal(await run(['--private-key=' + sender.scalar], h.deps), 2);
  assert.doesNotMatch(h.err.join('\n'), new RegExp(sender.scalar));
});

test('bad --rpc-url values are refused before anything else', async () => {
  for (const url of ['https://your-node.example', 'ws://your-node.example', 'ws://localhost.evil.example', 'wss://user:pass@your-node.example']) {
    const h = harness();
    assert.equal(await run([...payment, '--rpc-url', url], h.deps), 2, url);
    assert.deepEqual(h.connected, []);
  }
});
