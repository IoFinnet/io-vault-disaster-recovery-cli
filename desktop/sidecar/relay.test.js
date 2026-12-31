// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Integration tests for the relay: they build the Go sidecar with its stand-in backend
// (internal/sidecar/sidecartest/fakesidecar) and drive it through the relay, as the Electron main
// process will. A fake child process covers the responses a correct sidecar never sends.

import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { existsSync, mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';

import { Sidecar, SidecarError, SidecarStopped, _isUtf8ForTests, defaultEnv, startSidecar } from './relay.js';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const isWindows = process.platform === 'win32';
let workDir;
let binary;

// Values the stand-in backend returns (internal/sidecar/sidecartest). Public test data.
const VAULT = 'test-vault-1';
const SLOW_VAULT = 'slow-vault';
const ECDSA_HEX = '0000000000000000000000000000000000000000000000000000000000000001';
const WIF_MAINNET = 'KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn';

// Public-looking values for recover results from the fake child.
const PUB = '02' + '1'.repeat(64);
const ADDR = '0x' + 'a'.repeat(40);

// A hello result as the sidecar sends it.
const HELLO = Object.freeze({ version: 1, tool: 'fake', maxRequestBytes: 65536, maxResponseBytes: 16777216 });

const abs = (name) => (isWindows ? `C:\\backups\\${name}` : `/backups/${name}`);
const utf8 = (s) => new TextEncoder().encode(s);

before(() => {
  workDir = mkdtempSync(join(tmpdir(), 'sidecar-relay-'));
  binary = join(workDir, isWindows ? 'fakesidecar.exe' : 'fakesidecar');
  execFileSync('go', ['build', '-o', binary, './internal/sidecar/sidecartest/fakesidecar'], {
    cwd: repoRoot,
    stdio: 'inherit',
  });
});

after(() => rmSync(workDir, { recursive: true, force: true }));

async function started(args = [], timeouts) {
  const s = startSidecar(binary, { args, timeouts });
  const hello = await s.hello();
  assert.equal(hello.version, 1);
  assert.equal(hello.tool, 'fake');
  return s;
}

// A started sidecar whose child process the test can also write to directly.
async function startedRaw() {
  const child = spawn(binary, [], { stdio: ['pipe', 'pipe', 'pipe'], env: defaultEnv() });
  child.stderr.resume();
  const s = new Sidecar(child);
  await s.hello();
  return { s, child };
}

async function recovered(args) {
  const s = await started(args);
  const { inputs } = await s.addInputs([abs('signer.json')]);
  await s.setMnemonic(inputs[0].id, utf8('legal winner thank year'));
  const rec = await s.recover({ vault: VAULT });
  return { s, rec };
}

describe('relay with the Go sidecar', () => {
  it('runs a whole recovery', async () => {
    const s = await started();
    const { inputs } = await s.addInputs([abs('backup.zip'), abs('vs.dr')]);
    assert.equal(inputs.length, 3);
    assert.equal(inputs[0].source, 'backup.zip');

    await assert.rejects(s.verify(), (e) => e instanceof SidecarError && e.code === 'key_required');
    await s.addKeyFile(abs('vs.pem'));
    await s.setMnemonic(inputs[0].id, utf8('legal winner'));
    await s.setMnemonic(inputs[1].id, utf8('letter advice'));

    const v = await s.verify();
    assert.equal(v.vaults[0].id, VAULT);
    assert.equal(v.warnings.length, 1);

    const rec = await s.recover({ vault: VAULT, threshold: 2 });
    assert.match(rec.ecdsa.handle, /^[0-9a-f]{32}$/);
    assert.ok(!JSON.stringify(rec).includes(ECDSA_HEX), 'recover result holds a private key');
    assert.equal(rec.vault, VAULT);
    assert.match(rec.ecdsa.publicKey, /^0[23][0-9a-f]{64}$/);
    assert.match(rec.eddsa.publicKey, /^[0-9a-f]{64}$/);
    assert.ok(rec.eddsa.xrplAddress.startsWith('r') && rec.eddsa.solanaAddress.length >= 32);

    assert.equal((await s.reveal(rec.ecdsa.handle, 'hex')).secret, ECDSA_HEX);
    assert.equal((await s.reveal(rec.ecdsa.handle, 'wif_mainnet')).secret, WIF_MAINNET);

    const out = join(workDir, 'wallet.json');
    const res = await s.exportKeystore(rec.ecdsa.handle, out, utf8('a password'));
    assert.equal(res.path, out);
    assert.ok(existsSync(out));
    if (!isWindows) assert.equal(statSync(out).mode & 0o777, 0o600);
    await assert.rejects(s.exportKeystore(rec.ecdsa.handle, out, utf8('pw')), (e) => e.code === 'export_exists');

    await s.reset();
    await assert.rejects(s.reveal(rec.ecdsa.handle, 'hex'), (e) => e.code === 'unknown_handle');

    assert.deepEqual(await s.close(), { code: 0, signal: null });
  });

  it('overwrites the secrets it is given', async () => {
    const s = await started();
    const { inputs } = await s.addInputs([abs('signer.json')]);
    const phrase = utf8('legal winner thank year');
    await s.setMnemonic(inputs[0].id, phrase);
    assert.ok(phrase.every((b) => b === 0));
    await assert.rejects(s.setMnemonic(inputs[0].id, 'a string'), TypeError);
    await s.close();
  });

  it('reports operation errors and goes on', async () => {
    const s = await started();
    await assert.rejects(s.addInputs(['relative.json']), (e) => e.code === 'bad_path');
    await assert.rejects(s.addInputs([abs('bad.bin')]), (e) => e.code === 'unsupported_input');
    await assert.rejects(s.verify(), (e) => e.code === 'no_inputs');
    await s.addInputs([abs('a.json')]);
    assert.ok(!s.stopped);
    await s.close();
  });

  it('cancels a running request', async () => {
    const s = await started();
    await s.addInputs([abs('vs.dr')]);
    await s.addKeyFile(abs('k.pem'));
    const slow = s.recover({ vault: SLOW_VAULT });
    assert.deepEqual(await s.cancel(), { cancelled: true });
    await assert.rejects(slow, (e) => e instanceof SidecarError && e.code === 'cancelled');
    assert.deepEqual(await s.cancel(), { cancelled: false });
    await s.verify();
    await s.close();
  });

  it('refuses a second request while one is running, without stopping the sidecar', async () => {
    const s = await started();
    await s.addInputs([abs('vs.dr')]);
    await s.addKeyFile(abs('k.pem'));
    const slow = s.recover({ vault: SLOW_VAULT });
    await assert.rejects(s.verify(), /while recover is running/);
    await s.cancel();
    await assert.rejects(slow, (e) => e.code === 'cancelled');
    assert.ok(!s.stopped);
    await s.close();
  });

  it('kills the sidecar when a request times out', async () => {
    // The long timeout is shortened only once the inputs are in, so add_inputs cannot hit it.
    const timeouts = { long: 60000, short: 30000 };
    const s = await started([], timeouts);
    await s.addInputs([abs('vs.dr')]);
    await s.addKeyFile(abs('k.pem'));
    timeouts.long = 300;
    await assert.rejects(s.recover({ vault: SLOW_VAULT }), (e) => e instanceof SidecarStopped && /recover got no answer/.test(e.message));
    const { signal, code } = await s.exited;
    assert.ok(signal === 'SIGKILL' || (isWindows && code !== 0));
    await assert.rejects(s.verify(), SidecarStopped);
  });

  it('survives Cancel pressed twice', async () => {
    for (let i = 0; i < 50; i++) {
      const s = await started();
      try {
        await s.addInputs([abs('vs.dr')]);
        await s.addKeyFile(abs('k.pem'));
        const slow = s.recover({ vault: SLOW_VAULT });
        slow.catch(() => {});
        assert.deepEqual(await s.cancel(), { cancelled: true });
        // By now the request may already have answered 'cancelled' (nothing waits: false) or not
        // (still stopping: true). Either way the session must go on.
        const second = await s.cancel();
        assert.equal(typeof second.cancelled, 'boolean');
        await assert.rejects(slow, (e) => e instanceof SidecarError && e.code === 'cancelled');
        assert.ok(!s.stopped, s.stopped ? 'stopped' : '');
      } finally {
        await s.close();
      }
    }
  });

  it('stops after a protocol error from the sidecar, with its reason', async () => {
    const { s, child } = await startedRaw();
    // The relay never sends this; write it straight to the sidecar's stdin.
    child.stdin.write(frameOf(JSON.stringify({ v: 1, id: 2, op: 'eval', args: {} })));
    // The relay kills the sidecar as soon as it reads the protocol error, which can be before the
    // sidecar's own exit with code 2 (session_test.go checks that code).
    const { code, signal } = await s.exited;
    assert.ok(code === 2 || signal === 'SIGKILL', `exit code ${code}, signal ${signal}`);
    await assert.rejects(s.verify(), (e) => e instanceof SidecarStopped && /unknown_op/.test(e.message));
  });

  it('loses the keys when the handle expires', async () => {
    const { s, rec } = await recovered(['-handle-ttl', '200ms']);
    await new Promise((r) => setTimeout(r, 400));
    await assert.rejects(s.reveal(rec.ecdsa.handle, 'hex'), (e) => e.code === 'unknown_handle');
    await s.close();
  });

  it('ends the sidecar after the idle timeout', async () => {
    const s = await started(['-idle', '200ms']);
    assert.deepEqual(await s.exited, { code: 0, signal: null });
    await assert.rejects(s.verify(), SidecarStopped);
  });

  it('reads a protocol error even when the sidecar exits right after it, many at once', async () => {
    const runs = await Promise.all(
      Array.from({ length: 40 }, async () => {
        const { s, child } = await startedRaw();
        child.stdin.write(frameOf(JSON.stringify({ v: 1, id: 2, op: 'eval', args: {} })));
        await s.exited;
        try {
          await s.verify();
          return 'resolved';
        } catch (e) {
          return e.message;
        }
      }),
    );
    for (const r of runs) assert.match(r, /unknown_op/);
  });

  it('cancel racing a fast request never stops the session', async () => {
    const s = await started();
    for (let i = 0; i < 100; i++) {
      const p = s.reset();
      const c = await s.cancel();
      assert.equal(typeof c.cancelled, 'boolean');
      await p;
    }
    assert.ok(!s.stopped);
    await s.close();
  });

  it('cancel while hello is waiting answers false', async () => {
    const s = startSidecar(binary);
    const h = s.hello();
    assert.deepEqual(await s.cancel(), { cancelled: false });
    assert.equal((await h).version, 1);
    await s.close();
  });

  it('passes warnings with an operation error', async () => {
    const s = await started();
    await s.addInputs([abs('a.json')]);
    await assert.rejects(s.verify(), (e) => e instanceof SidecarError && e.code === 'mnemonic_required' && Array.isArray(e.warnings));
    await s.close();
  });

  it('keeps the caller\'s secret when the request is refused', async () => {
    const s = await started();
    await s.addInputs([abs('vs.dr')]);
    await s.addKeyFile(abs('k.pem'));
    const slow = s.recover({ vault: SLOW_VAULT });
    const phrase = utf8('legal winner');
    await assert.rejects(s.setMnemonic('0'.repeat(32), phrase), /while recover is running/);
    assert.ok(phrase.some((b) => b !== 0), 'phrase wiped for a refused request');
    await s.cancel();
    await assert.rejects(slow, (e) => e.code === 'cancelled');
    await s.close();
    await assert.rejects(s.setMnemonic('0'.repeat(32), phrase), SidecarStopped);
    assert.ok(phrase.some((b) => b !== 0));
  });

  it('rejects a waiting request on close', async () => {
    const s = await started();
    await s.addInputs([abs('vs.dr')]);
    await s.addKeyFile(abs('k.pem'));
    const slow = s.recover({ vault: SLOW_VAULT });
    const exit = s.close();
    await assert.rejects(slow, SidecarStopped);
    assert.equal((await exit).code, 0);
    await assert.rejects(s.verify(), /closed/);
  });

  it('starts with a temp directory in its environment', async () => {
    const s = startSidecar(binary, { tempDir: workDir });
    assert.equal((await s.hello()).version, 1);
    assert.deepEqual(await s.close(), { code: 0, signal: null });
  });

  it('settles when the sidecar cannot be started', async () => {
    const s = startSidecar(join(workDir, 'does-not-exist'));
    await assert.rejects(s.hello(), SidecarStopped);
    const exit = await s.close(100);
    assert.ok(exit.error);
  });

  it('kills a sidecar that does not exit after close', async () => {
    const child = fakeChild();
    const s = new Sidecar(child);
    child.stdin.end = () => {}; // never closes
    const exit = s.close(50);
    assert.equal((await exit).signal, 'SIGKILL');
  });
});

// A stand-in child process: what the relay writes is readable from child.written, and what it
// reads is pushed with respond().
function fakeChild() {
  const child = new EventEmitter();
  child.stdin = new PassThrough();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.exitCode = null;
  child.signalCode = null;
  child.written = [];
  child.stdin.on('data', (b) => child.written.push(Buffer.from(b)));
  child.pid = 4242;
  child.kill = (signal) => {
    if (child.signalCode) return true;
    child.signalCode = signal;
    setImmediate(() => {
      child.emit('exit', null, signal);
      child.emit('close', null, signal);
    });
    return true;
  };
  child.respond = (obj) =>
    child.stdout.write(Buffer.isBuffer(obj) ? frameOf(obj) : frameOf(typeof obj === 'string' ? obj : JSON.stringify(obj)));
  return child;
}

// A relay on a fake child that has already answered hello (request 1).
async function greeted(timeouts) {
  const child = fakeChild();
  const s = new Sidecar(child, timeouts);
  const h = s.hello();
  child.respond({ v: 1, id: 1, ok: true, result: HELLO });
  await h;
  child.written.length = 0;
  return { child, s };
}

// The requests the relay wrote to a fake child, decoded.
function sentRequests(child) {
  const buf = Buffer.concat(child.written);
  const out = [];
  for (let off = 0; off + 4 <= buf.length; ) {
    const n = buf.readUInt32BE(off);
    out.push(JSON.parse(buf.subarray(off + 4, off + 4 + n).toString()));
    off += 4 + n;
  }
  return out;
}

function frameOf(text) {
  const body = Buffer.isBuffer(text) ? text : Buffer.from(text, 'utf8');
  const f = Buffer.alloc(4 + body.length);
  f.writeUInt32BE(body.length, 0);
  body.copy(f, 4);
  return f;
}

describe('UTF-8 check on secrets', () => {
  it('agrees with a strict decoder', () => {
    const strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    const valid = (b) => {
      try {
        strict.decode(b);
        return true;
      } catch {
        return false;
      }
    };
    const cases = [[0xff], [0xc0, 0x80], [0xed, 0xa0, 0x80], [0xf4, 0x90, 0x80, 0x80], [0xe2, 0x82], [0xf0, 0x9f, 0x98, 0x80], [0xc3, 0xa9]];
    for (let i = 0; i < 20000; i++) {
      const n = 1 + Math.floor(Math.random() * 6);
      cases.push(Array.from({ length: n }, () => (Math.random() < 0.5 ? Math.floor(Math.random() * 256) : 0x80 + Math.floor(Math.random() * 0x40))));
    }
    for (const c of cases) {
      const b = Uint8Array.from(c);
      assert.equal(_isUtf8ForTests(b), valid(b), `bytes ${c.map((x) => x.toString(16)).join(' ')}`);
    }
  });

  it('refuses a phrase that is not UTF-8 without sending it', async () => {
    const { child, s } = await greeted();
    await assert.rejects(s.setMnemonic('0'.repeat(32), Uint8Array.from([0xff])), RangeError);
    assert.equal(child.written.length, 0);
  });
});

describe('defaultEnv', () => {
  it('passes nothing but SystemRoot on Windows', () => {
    const env = defaultEnv();
    assert.deepEqual(Object.keys(env), isWindows ? ['SystemRoot'] : []);
  });

  it('passes the temp directory it is given, and nothing else', () => {
    const dir = isWindows ? 'C:\\Users\\u\\AppData\\Local\\Temp' : '/home/u/tmp';
    const env = defaultEnv(dir);
    assert.deepEqual(env, isWindows ? { SystemRoot: env.SystemRoot, TMP: dir, TEMP: dir } : { TMPDIR: dir });
  });

  it('refuses a temp directory that is not an absolute path', () => {
    for (const dir of ['', 'tmp', '/tmp\n', 1]) {
      assert.throws(() => defaultEnv(dir), Error, JSON.stringify(dir));
    }
  });
});

describe('relay checks every response', () => {
  const bad = [
    ['not JSON', 'not json'],
    ['an array', '[]'],
    ['wrong version', { v: 2, id: 1, ok: true, result: {} }],
    ['unrequested id', { v: 1, id: 9, ok: true, result: {} }],
    ['ok not boolean', { v: 1, id: 1, ok: 'yes', result: {} }],
    ['result not an object', { v: 1, id: 1, ok: true, result: 'x' }],
    ['error without code', { v: 1, id: 1, ok: false, error: { message: 'm' } }],
    ['bad warnings', { v: 1, id: 1, ok: true, result: {}, warnings: 'w' }],
    ['result and error', { v: 1, id: 1, ok: true, result: {}, error: { code: 'c', message: 'm' } }],
  ];
  for (const [name, response] of bad) {
    it(`kills the sidecar on ${name}`, async () => {
      const child = fakeChild();
      const s = new Sidecar(child);
      const p = s.hello();
      child.respond(response);
      await assert.rejects(p, SidecarStopped);
      assert.equal(child.signalCode, 'SIGKILL');
    });
  }

  for (const [name, response] of [
    ['an unknown error code', { v: 1, id: 1, ok: false, error: { code: 'anything_goes', message: 'm' } }],
    ['an unknown envelope field', { v: 1, id: 1, ok: true, result: HELLO, extra: 1 }],
    ['extra fields in error', { v: 1, id: 1, ok: false, error: { code: 'internal', message: 'm', x: 1 } }],
    ['id 0 with an operation error', { v: 1, id: 0, ok: false, error: { code: 'wrong_mnemonic', message: 'm' } }],
    ['id 0 with success', { v: 1, id: 0, ok: true, result: {} }],
    ['a hello with another version', { v: 1, id: 1, ok: true, result: { ...HELLO, version: 99 } }],
    ['a hello without a tool version', { v: 1, id: 1, ok: true, result: { ...HELLO, tool: 7 } }],
    ['a hello with other frame limits', { v: 1, id: 1, ok: true, result: { ...HELLO, maxResponseBytes: 2 ** 31 } }],
    ['a warnings field in a result', { v: 1, id: 1, ok: true, result: { version: 1, warnings: 'x' } }],
    ['an operation error on hello', { v: 1, id: 1, ok: false, error: { code: 'internal', message: 'm' } }],
    ['extra fields in a warning', { v: 1, id: 1, ok: true, result: HELLO, warnings: [{ code: 'c', message: 'm', secret: 'x' }] }],
    ['an overlong error message', { v: 1, id: 1, ok: false, error: { code: 'internal', message: 'x'.repeat(5000) } }],
    ['an id that is not an integer', { v: 1, id: 1.5, ok: true, result: HELLO }],
    ['an id out of range', { v: 1, id: 2 ** 31, ok: true, result: HELLO }],
    ['invalid UTF-8', Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d])],
  ]) {
    it(`kills the sidecar on ${name}`, async () => {
      const child = fakeChild();
      const s = new Sidecar(child);
      const p = s.hello();
      child.respond(response);
      await assert.rejects(p, SidecarStopped);
      assert.equal(child.signalCode, 'SIGKILL');
      await assert.rejects(s.reset(), SidecarStopped);
    });
  }

  const INPUT = Object.freeze({ id: 'a'.repeat(32), name: 'signer-a.json', kind: 'mobile', needsMnemonic: true });
  const VAULT_ROW = Object.freeze({ id: 'v', name: 'Treasury', threshold: 2, shares: 3, curves: ['secp256k1', 'ed25519'] });
  for (const [name, call, result] of [
    ['add_inputs, inputs not a list', (s) => s.addInputs(['/a.json']), { inputs: 'not a list', privateKey: '00' }],
    ['add_inputs, a bad input id', (s) => s.addInputs(['/a.json']), { inputs: [{ ...INPUT, id: 'NOT-AN-ID' }] }],
    ['add_inputs, the same id twice', (s) => s.addInputs(['/a.json']), { inputs: [INPUT, INPUT] }],
    ['add_inputs, an unknown kind', (s) => s.addInputs(['/a.json']), { inputs: [{ ...INPUT, kind: 'key' }] }],
    ['add_inputs, needsMnemonic not a boolean', (s) => s.addInputs(['/a.json']), { inputs: [{ ...INPUT, needsMnemonic: 'yes' }] }],
    ['add_inputs, a source that is not a string', (s) => s.addInputs(['/a.json']), { inputs: [{ ...INPUT, source: 1 }] }],
    ['add_key_file, a bad id', (s) => s.addKeyFile('/k.pem'), { id: 'NOT-AN-ID' }],
    ['verify, vaults not a list', (s) => s.verify(), { vaults: {} }],
    ['verify, a vault id that is not printable ASCII', (s) => s.verify(), { vaults: [{ ...VAULT_ROW, id: 'v\n' }] }],
    ['verify, a negative threshold', (s) => s.verify(), { vaults: [{ ...VAULT_ROW, threshold: -1 }] }],
    ['verify, a threshold over the limit', (s) => s.verify(), { vaults: [{ ...VAULT_ROW, threshold: 1001 }] }],
    ['verify, shares not an integer', (s) => s.verify(), { vaults: [{ ...VAULT_ROW, shares: 1.5 }] }],
    ['verify, an unknown curve', (s) => s.verify(), { vaults: [{ ...VAULT_ROW, curves: ['p256'] }] }],
    ['verify, a curve twice', (s) => s.verify(), { vaults: [{ ...VAULT_ROW, curves: ['ed25519', 'ed25519'] }] }],
  ]) {
    it(`kills the sidecar on a result of ${name}`, async () => {
      const { child, s } = await greeted();
      const p = call(s);
      child.respond({ v: 1, id: 2, ok: true, result });
      await assert.rejects(p, (e) => e instanceof SidecarStopped && /malformed result/.test(e.message));
      assert.equal(child.signalCode, 'SIGKILL');
    });
  }

  it('hands on only the result fields it knows', async () => {
    const extra = { privateKey: '00'.repeat(32) };
    for (const [call, result, want] of [
      [(s) => s.addInputs(['/a.json']), { inputs: [{ ...INPUT, ...extra }], ...extra }, { inputs: [INPUT] }],
      [(s) => s.addKeyFile('/k.pem'), { id: 'b'.repeat(32), ...extra }, { id: 'b'.repeat(32) }],
      [(s) => s.verify(), { vaults: [{ ...VAULT_ROW, ...extra }], ...extra }, { vaults: [VAULT_ROW] }],
      // A version 4 mobile backup carries no threshold: 0 passes, recover needs it as an argument.
      [(s) => s.verify(), { vaults: [{ ...VAULT_ROW, threshold: 0 }] }, { vaults: [{ ...VAULT_ROW, threshold: 0 }] }],
      [(s) => s.setMnemonic('a'.repeat(32), utf8('legal winner')), extra, {}],
      [(s) => s.reset(), extra, {}],
    ]) {
      const { child, s } = await greeted();
      const p = call(s);
      child.respond({ v: 1, id: 2, ok: true, result });
      assert.deepEqual(await p, want);
      assert.ok(!s.stopped);
    }
  });

  it('kills the sidecar on a reveal without a secret', async () => {
    const { child, s } = await greeted();
    const p = s.reveal('0'.repeat(32), 'hex');
    child.respond({ v: 1, id: 2, ok: true, result: {} });
    await assert.rejects(p, SidecarStopped);
  });

  it('kills the sidecar when a cancel is never answered', async () => {
    const { child, s } = await greeted({ long: 60000, short: 100 });
    const slow = s.recover({ vault: 'v' });
    const c = s.cancel();
    await assert.rejects(c, (e) => e instanceof SidecarStopped && /cancel got no answer/.test(e.message));
    await assert.rejects(slow, SidecarStopped);
    assert.equal(child.signalCode, 'SIGKILL');
  });

  it('reads two responses that arrive in one chunk, either order', async () => {
    // The sidecar answers cancel `true` before the request stops, or `false` after it finished.
    const recovered = { vault: 'v', threshold: 1, ecdsa: { handle: '0'.repeat(32), publicKey: PUB, ethereumAddress: ADDR }, expiresInSeconds: 1 };
    for (const [first, second, cancelled] of [
      [{ v: 1, id: 3, ok: true, result: { cancelled: true } }, { v: 1, id: 2, ok: false, error: { code: 'cancelled', message: 'cancelled' } }, true],
      [{ v: 1, id: 2, ok: true, result: recovered }, { v: 1, id: 3, ok: true, result: { cancelled: false } }, false],
    ]) {
      const { child, s } = await greeted();
      const slow = s.recover({ vault: 'v' });
      const c = s.cancel();
      child.stdout.write(Buffer.concat([frameOf(JSON.stringify(first)), frameOf(JSON.stringify(second))]));
      assert.deepEqual(await c, { cancelled });
      if (cancelled) await assert.rejects(slow, (e) => e instanceof SidecarError && e.code === 'cancelled');
      else assert.equal((await slow).vault, 'v');
    }
  });

  it('overwrites a revealed key split across reads', async () => {
    const { child, s } = await greeted();
    const p = s.reveal('0'.repeat(32), 'hex');
    const f = frameOf(JSON.stringify({ v: 1, id: 2, ok: true, result: { secret: 'ab'.repeat(32) } }));
    const parts = [f.subarray(0, 3), f.subarray(3, 30), f.subarray(30)].map((b) => Buffer.from(b));
    for (const b of parts) child.stdout.write(b);
    assert.equal((await p).secret, 'ab'.repeat(32));
    for (const b of parts) assert.ok(b.every((x) => x === 0), 'a chunk was left in memory');
  });

  for (const len of [0, 1]) {
    it(`kills the sidecar on a response length of ${len}`, async () => {
      const child = fakeChild();
      const s = new Sidecar(child);
      const p = s.hello();
      const hdr = Buffer.alloc(4 + len);
      hdr.writeUInt32BE(len, 0);
      child.stdout.write(hdr);
      await assert.rejects(p, (e) => e instanceof SidecarStopped && /length/.test(e.message));
    });
  }

  for (const [name, result] of [
    ['a private key field', { vault: 'v', threshold: 1, ecdsa: { handle: '0'.repeat(32), publicKey: PUB, ethereumAddress: ADDR, privateKey: 'k' }, expiresInSeconds: 1 }],
    ['no handle', { vault: 'v', threshold: 1, ecdsa: { publicKey: PUB, ethereumAddress: ADDR }, expiresInSeconds: 1 }],
    ['an extra top-level field', { vault: 'v', threshold: 1, ecdsa: { handle: '0'.repeat(32), publicKey: PUB, ethereumAddress: ADDR }, expiresInSeconds: 1, secret: 'k' }],
  ]) {
    it(`kills the sidecar on a recover result with ${name}`, async () => {
      const { child, s } = await greeted();
      const p = s.recover({ vault: 'v' });
      child.respond({ v: 1, id: 2, ok: true, result });
      await assert.rejects(p, SidecarStopped);
    });
  }

  for (const [name, ecdsa] of [
    ['a private key as the public key', { handle: '0'.repeat(32), publicKey: '0'.repeat(63) + '1', ethereumAddress: ADDR }],
    ['an empty address', { handle: '0'.repeat(32), publicKey: PUB, ethereumAddress: '' }],
  ]) {
    it(`kills the sidecar on a recover result with ${name}`, async () => {
      const { child, s } = await greeted();
      const p = s.recover({ vault: 'v' });
      child.respond({ v: 1, id: 2, ok: true, result: { vault: 'v', threshold: 1, ecdsa, expiresInSeconds: 1 } });
      await assert.rejects(p, SidecarStopped);
    });
  }

  it('kills the sidecar on cancel false after the request stopped as cancelled', async () => {
    const { child, s } = await greeted();
    const p = s.verify();
    const c = s.cancel();
    child.respond({ v: 1, id: 2, ok: false, error: { code: 'cancelled', message: 'cancelled' } });
    await assert.rejects(p, SidecarError);
    child.respond({ v: 1, id: 3, ok: true, result: { cancelled: false } });
    await assert.rejects(c, SidecarStopped);
  });

  it('does not send a second cancel after one was answered false', async () => {
    const { child, s } = await greeted();
    const p = s.verify();
    const c = s.cancel();
    child.respond({ v: 1, id: 3, ok: true, result: { cancelled: false } });
    await c;
    assert.deepEqual(await s.cancel(), { cancelled: false });
    assert.equal(sentRequests(child).length, 2);
    child.respond({ v: 1, id: 2, ok: false, error: { code: 'cancelled', message: 'cancelled' } });
    await assert.rejects(p, SidecarStopped);
  });

  it('kills the sidecar on a recover result for another vault, or one handle for both keys', async () => {
    for (const result of [
      { vault: 'someone-else', threshold: 1, ecdsa: { handle: '0'.repeat(32), publicKey: PUB, ethereumAddress: ADDR }, expiresInSeconds: 1 },
      { vault: 'v', threshold: 1e9, ecdsa: { handle: '0'.repeat(32), publicKey: PUB, ethereumAddress: ADDR }, expiresInSeconds: 1 },
      {
        vault: 'v',
        threshold: 1,
        ecdsa: { handle: '0'.repeat(32), publicKey: PUB, ethereumAddress: ADDR },
        eddsa: { handle: '0'.repeat(32), publicKey: 'a'.repeat(64) },
        expiresInSeconds: 1,
      },
    ]) {
      const { child, s } = await greeted();
      const p = s.recover({ vault: 'v' });
      child.respond({ v: 1, id: 2, ok: true, result });
      await assert.rejects(p, SidecarStopped);
    }
  });

  it('accepts a request that finishes after cancel answered true', async () => {
    const { child, s } = await greeted();
    const p = s.reset();
    const c = s.cancel();
    child.respond({ v: 1, id: 3, ok: true, result: { cancelled: true } });
    child.respond({ v: 1, id: 2, ok: true, result: {} });
    assert.deepEqual(await c, { cancelled: true });
    await p;
    assert.ok(!s.stopped);
  });

  it('kills the sidecar on an export result naming another path', async () => {
    const { child, s } = await greeted();
    const p = s.exportKeystore('0'.repeat(32), '/home/u/w.json', utf8('pw'));
    child.respond({ v: 1, id: 2, ok: true, result: { path: '/tmp/elsewhere.json' } });
    await assert.rejects(p, SidecarStopped);
  });

  it('kills the sidecar on a response with a byte order mark', async () => {
    const child = fakeChild();
    const s = new Sidecar(child);
    const p = s.hello();
    child.respond(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify({ v: 1, id: 1, ok: true, result: HELLO }))]));
    await assert.rejects(p, SidecarStopped);
  });

  it('does not leave an unhandled rejection for a cancel nobody awaits', async () => {
    const unhandled = [];
    const onUnhandled = (e) => unhandled.push(e);
    process.on('unhandledRejection', onUnhandled);
    try {
      const { s } = await greeted();
      const p = s.verify();
      p.catch(() => {});
      s.cancel(); // not awaited
      s.kill('window closed');
      s.cancel(); // not awaited, on a stopped sidecar
      await new Promise((r) => setTimeout(r, 20));
      assert.deepEqual(unhandled, []);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });

  it('kills the sidecar on a reveal secret that is not hex or WIF', async () => {
    const { child, s } = await greeted();
    const p = s.reveal('0'.repeat(32), 'hex');
    child.respond({ v: 1, id: 2, ok: true, result: { secret: '<script>' } });
    await assert.rejects(p, SidecarStopped);
  });

  it('kills the sidecar on a cancelled error for a request never cancelled', async () => {
    const { child, s } = await greeted();
    const p = s.verify();
    child.respond({ v: 1, id: 2, ok: false, error: { code: 'cancelled', message: 'cancelled' } });
    await assert.rejects(p, SidecarStopped);
  });

  it('kills the sidecar on cancel true after the request was answered', async () => {
    const { child, s } = await greeted();
    const p = s.verify();
    const c = s.cancel();
    child.respond({ v: 1, id: 2, ok: true, result: { vaults: [] } });
    await p;
    child.respond({ v: 1, id: 3, ok: true, result: { cancelled: true } });
    await assert.rejects(c, SidecarStopped);
  });

  it('kills the sidecar on a cancelled error after cancel answered false', async () => {
    const { child, s } = await greeted();
    const p = s.verify();
    const c = s.cancel();
    child.respond({ v: 1, id: 3, ok: true, result: { cancelled: false } });
    assert.deepEqual(await c, { cancelled: false });
    child.respond({ v: 1, id: 2, ok: false, error: { code: 'cancelled', message: 'cancelled' } });
    await assert.rejects(p, SidecarStopped);
  });

  it('kills the sidecar on a duplicate answer', async () => {
    const { child, s } = await greeted();
    const p = s.reset();
    child.respond({ v: 1, id: 2, ok: true, result: {} });
    await p;
    child.respond({ v: 1, id: 2, ok: true, result: {} });
    await new Promise((r) => setImmediate(r));
    assert.ok(s.stopped);
  });

  it('keeps the first reason when the kill itself fails', async () => {
    const { child, s } = await greeted({ long: 60000, short: 50 });
    child.kill = () => {
      child.emit('error', Object.assign(new Error('kill EPERM'), { code: 'EPERM' }));
      return false;
    };
    await assert.rejects(s.reset(), (e) => /no answer/.test(e.message));
  });

  it('stops on a stdout error', async () => {
    const { child, s } = await greeted();
    const p = s.verify();
    child.stdout.emit('error', new Error('EIO'));
    await assert.rejects(p, (e) => e instanceof SidecarStopped && /EIO/.test(e.message));
  });

  it('kills the sidecar on a cancel answered with an operation error', async () => {
    const { child, s } = await greeted();
    const slow = s.recover({ vault: 'v' });
    const c = s.cancel();
    child.respond({ v: 1, id: 3, ok: false, error: { code: 'wrong_mnemonic', message: 'm' } });
    await assert.rejects(c, SidecarStopped);
    await assert.rejects(slow, SidecarStopped);
  });

  it('kills the sidecar on an oversized response length', async () => {
    const child = fakeChild();
    const s = new Sidecar(child);
    const p = s.hello();
    const hdr = Buffer.alloc(4);
    hdr.writeUInt32BE(16 * 1024 * 1024 + 1, 0);
    child.stdout.write(hdr);
    await assert.rejects(p, (e) => e instanceof SidecarStopped && /length/.test(e.message));
    assert.equal(child.signalCode, 'SIGKILL');
  });

  it('reassembles a response split across reads', async () => {
    const child = fakeChild();
    const s = new Sidecar(child);
    const p = s.hello();
    const f = frameOf(JSON.stringify({ v: 1, id: 1, ok: true, result: HELLO }));
    for (const b of f) child.stdout.write(Buffer.from([b]));
    assert.deepEqual(await p, HELLO);
  });

  it('sends ids in increasing order, framed', async () => {
    const child = fakeChild();
    const s = new Sidecar(child);
    const p1 = s.hello();
    child.respond({ v: 1, id: 1, ok: true, result: HELLO });
    await p1;
    const p2 = s.reset();
    child.respond({ v: 1, id: 2, ok: true, result: {} });
    await p2;
    const sent = Buffer.concat(child.written);
    const first = JSON.parse(sent.subarray(4, 4 + sent.readUInt32BE(0)).toString());
    assert.deepEqual(first, { v: 1, id: 1, op: 'hello', args: { versions: [1] } });
  });

  it('refuses a request larger than the frame limit without sending it or using an id', async () => {
    const { child, s } = await greeted();
    const paths = Array.from({ length: 200 }, (_, i) => '/' + 'a'.repeat(400) + i);
    await assert.rejects(s.addInputs(paths), /larger than/);
    assert.equal(child.written.length, 0);
    assert.ok(!s.stopped);
    const p = s.reset();
    child.respond({ v: 1, id: 2, ok: true, result: {} });
    await p;
    assert.equal(sentRequests(child)[0].id, 2);
  });

  it('refuses bad arguments locally and leaves the session usable', async () => {
    const { child, s } = await greeted();
    await assert.rejects(s.addInputs([1n]), RangeError);
    const sparse = ['/backups/a.json'];
    sparse[2] = '/backups/b.json';
    await assert.rejects(s.addInputs(sparse), RangeError);
    await assert.rejects(s.addInputs([]), RangeError);
    await assert.rejects(s.addInputs(['/a\nb']), RangeError);
    await assert.rejects(s.addInputs(['/a\u0085b']), RangeError);
    const phrase = utf8('legal winner');
    await assert.rejects(s.setMnemonic('not-an-id', phrase), TypeError);
    assert.ok(phrase.some((b) => b !== 0), 'phrase wiped for a refused request');
    await assert.rejects(s.recover({ vault: 'vault\u00e9' }), RangeError);
    await assert.rejects(s.recover({ vault: 'v', threshold: 0 }), RangeError);
    await assert.rejects(s.recover(), RangeError);
    await assert.rejects(s.reveal('0'.repeat(32), 'pem'), RangeError);
    await assert.rejects(s.exportKeystore('ABC', '/w.json', utf8('pw')), TypeError);
    const p = s.reset();
    child.respond({ v: 1, id: 2, ok: true, result: {} });
    await p;
    assert.deepEqual(sentRequests(child).map((r) => [r.id, r.op]), [[2, 'reset']]);
    assert.ok(!s.stopped);
  });

  it('refuses a secret outside 1 to 1024 bytes without sending it or wiping it', async () => {
    const { child, s } = await greeted();
    await assert.rejects(async () => s.setMnemonic('0'.repeat(32), new Uint8Array(0)), RangeError);
    const big = new Uint8Array(1500).fill(97);
    await assert.rejects(async () => s.exportKeystore('0'.repeat(32), '/w.json', big), RangeError);
    assert.ok(big.every((b) => b === 97));
    assert.equal(child.written.length, 0);
    assert.ok(!s.stopped);
  });

  it('refuses requests before hello, and a second hello', async () => {
    const child = fakeChild();
    const s = new Sidecar(child);
    await assert.rejects(s.verify(), /before hello/);
    const h = s.hello();
    await assert.rejects(s.hello(), /already sent/);
    child.respond({ v: 1, id: 1, ok: true, result: HELLO });
    await h;
    assert.equal(sentRequests(child).length, 1);
  });

  it('omits null overrides from recover', async () => {
    const { child, s } = await greeted();
    const p = s.recover({ vault: 'v', requestId: null, threshold: null });
    child.respond({ v: 1, id: 2, ok: false, error: { code: 'unknown_vault', message: 'm' } });
    await assert.rejects(p, SidecarError);
    assert.deepEqual(sentRequests(child)[0].args, { vault: 'v' });
  });

  it('sends a cancel for a new request even if an old cancel is still unanswered', async () => {
    const { child, s } = await greeted();
    const r1 = s.recover({ vault: 'v' }); // id 2
    const c1 = s.cancel(); // id 3
    assert.equal(s.cancel(), c1, 'a second cancel for the same request is the same promise');
    child.respond({ v: 1, id: 2, ok: true, result: { vault: 'v', threshold: 1, ecdsa: { handle: '0'.repeat(32), publicKey: PUB, ethereumAddress: ADDR }, expiresInSeconds: 1 } });
    await r1;
    const r2 = s.recover({ vault: 'v' }); // id 4
    const c2 = s.cancel(); // id 5
    assert.deepEqual(sentRequests(child).map((r) => [r.id, r.op]), [[2, 'recover'], [3, 'cancel'], [4, 'recover'], [5, 'cancel']]);
    child.respond({ v: 1, id: 3, ok: true, result: { cancelled: false } });
    child.respond({ v: 1, id: 5, ok: true, result: { cancelled: true } });
    child.respond({ v: 1, id: 4, ok: false, error: { code: 'cancelled', message: 'cancelled' } });
    assert.deepEqual(await c1, { cancelled: false });
    assert.deepEqual(await c2, { cancelled: true });
    await assert.rejects(r2, (e) => e.code === 'cancelled');
  });

  it('stops on an id 0 protocol error, rejecting the waiting request with its reason', async () => {
    const { child, s } = await greeted();
    const p = s.reset();
    child.respond({ v: 1, id: 0, ok: false, error: { code: 'bad_json', message: 'body is not valid JSON' } });
    await assert.rejects(p, (e) => e instanceof SidecarStopped && /bad_json/.test(e.message));
  });

  it('rejects a waiting request when the sidecar exits without answering', async () => {
    const { child, s } = await greeted();
    const p = s.verify();
    child.emit('exit', 1, null);
    child.emit('close', 1, null);
    await assert.rejects(p, (e) => e instanceof SidecarStopped && /code 1/.test(e.message));
    assert.deepEqual(await s.exited, { code: 1, signal: null });
  });

  it('still reads the last response when stdin fails first', async () => {
    const { child, s } = await greeted();
    const p = s.reset();
    child.stdin.emit('error', new Error('EPIPE'));
    child.respond({ v: 1, id: 2, ok: false, error: { code: 'bad_args', message: 'reset: unknown argument' } });
    await assert.rejects(p, (e) => e instanceof SidecarStopped && /bad_args/.test(e.message));
  });

  it('does not throw when killing fails', async () => {
    const { child, s } = await greeted();
    child.kill = () => {
      child.emit('error', Object.assign(new Error('kill EPERM'), { code: 'EPERM' }));
      return false;
    };
    s.kill();
    s.kill();
    assert.ok(s.stopped);
  });

  it('is safe to cancel, close and kill a stopped sidecar', async () => {
    const { child, s } = await greeted();
    s.kill();
    await assert.rejects(s.cancel(), SidecarStopped);
    s.kill();
    const a = await s.close(50);
    const b = await s.close(50);
    assert.deepEqual(a, b);
    assert.equal(child.signalCode, 'SIGKILL');
  });
});
