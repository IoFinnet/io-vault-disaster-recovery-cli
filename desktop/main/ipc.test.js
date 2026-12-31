// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The main process's handlers against the real sidecar (cmd/dr-sidecar) and the repository's test
// backups, with the native dialogs replaced by queues of answers. This is the app's recovery path
// without Electron.

import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { Engine } from './engine.js';
import { BAD_REQUEST, CHANNELS, ENGINE_STOPPED, MAX_FILES_PER_PICK, TOO_MANY_FILES, handlers, settle } from './ipc.js';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const fixture = (name) => join(repoRoot, 'test-files', name);

// Public test fixtures and their expected keys, as in tool_test.go.
const PHRASES = {
  'new_bvn.json':
    'domain damp hill depth label eye erode dutch impulse betray floor donate bonus hover bitter ring unfold poet identify capital combine question profit april',
  'new_x2q.json':
    'found midnight praise exhibit weather neutral inmate strong grass famous blind pet frozen shock avocado ring fringe planet opera license stand coil beauty capable',
  'new_u44.json':
    'aerobic foam smooth immune card tragic window myth planet notice piece agree add target tortoise weather kite track spot dish dignity twice gadget spell',
};
const VAULT = 'yz5x2a7zhwwt7r0lv4gklqns';
const ADDRESS = '0x620Ac72121234f1b313BD4e8b78C81323502679A';
const ECDSA_HEX = '4cc05b1d3216da8ef91729744159019b25ea1ed5932e387199f1de6ff6667ac2';

let workDir;
let binary;

// A cold build of the sidecar (no module or build cache, as in CI) can take minutes on Windows.
before(
  () => {
    workDir = mkdtempSync(join(tmpdir(), 'dr-desktop-ipc-'));
    binary = join(workDir, process.platform === 'win32' ? 'dr-sidecar.exe' : 'dr-sidecar');
    // A development build: the tests run outside the network jail.
    execFileSync('go', ['build', '-tags', 'devunisolated', '-o', binary, './cmd/dr-sidecar'], { cwd: repoRoot, stdio: 'inherit' });
  },
  { timeout: 10 * 60 * 1000 },
);

after(() => rmSync(workDir, { recursive: true, force: true }));

/** Dialogs that answer from queues; an empty queue is a cancelled dialog. */
function fakeDialogs() {
  const opens = [];
  const saves = [];
  return {
    opens,
    saves,
    open: async () => opens.shift() ?? null,
    save: async () => saves.shift() ?? null,
  };
}

function setup() {
  // The sidecar's temporary files go in the test's own directory.
  const engine = new Engine(binary, { tempDir: workDir });
  const dialogs = fakeDialogs();
  const table = handlers(engine, dialogs, { version: 'test', isolated: false });
  const call = (channel, ...args) => settle(table[channel], args);
  return { engine, dialogs, call };
}

describe('ipc handlers', () => {
  it('covers every channel', () => {
    const { engine } = setup();
    assert.deepEqual(Object.keys(handlers(engine, fakeDialogs(), { version: 'x', isolated: false })).sort(), Object.values(CHANNELS).sort());
  });

  it('recovers a vault from picked files, shows a key and exports a keystore', async () => {
    const { engine, dialogs, call } = setup();
    try {
      const info = await call(CHANNELS.info);
      assert.deepEqual(info.result, { version: 'test', isolated: false, platform: process.platform });

      // A cancelled dialog adds nothing.
      assert.deepEqual(await call(CHANNELS.pickInputs), { ok: true, result: { inputs: [], warnings: [] } });

      dialogs.opens.push(Object.keys(PHRASES).map(fixture));
      const picked = await call(CHANNELS.pickInputs);
      assert.equal(picked.ok, true);
      assert.equal(picked.result.inputs.length, 3);
      for (const input of picked.result.inputs) {
        const r = await call(CHANNELS.setMnemonic, input.id, PHRASES[input.name]);
        assert.deepEqual(r, { ok: true, result: {} });
      }

      const verified = await call(CHANNELS.verify);
      assert.equal(verified.ok, true);
      assert.equal(verified.result.vaults.length, 14);

      const recovered = await call(CHANNELS.recover, { vault: VAULT });
      assert.equal(recovered.ok, true);
      assert.equal(recovered.result.ecdsa.ethereumAddress, ADDRESS);
      assert.equal(JSON.stringify(recovered.result).includes(ECDSA_HEX), false, 'no private key in the recover result');

      const shown = await call(CHANNELS.reveal, recovered.result.ecdsa.handle, 'hex');
      assert.deepEqual(shown, { ok: true, result: { secret: ECDSA_HEX } });

      // A cancelled save dialog writes nothing.
      assert.deepEqual(await call(CHANNELS.exportKeystore, recovered.result.ecdsa.handle, 'pw'), { ok: true, result: null });
      const out = join(workDir, 'wallet.json');
      dialogs.saves.push(out);
      const exported = await call(CHANNELS.exportKeystore, recovered.result.ecdsa.handle, 'pw');
      assert.deepEqual(exported, { ok: true, result: { path: out } });
      assert.equal(existsSync(out), true);

      dialogs.saves.push(out);
      const again = await call(CHANNELS.exportKeystore, recovered.result.ecdsa.handle, 'pw');
      assert.equal(again.ok, false);
      assert.equal(again.error.code, 'export_exists');
      assert.match(again.error.message, /never replaces a file/);

      assert.deepEqual(await call(CHANNELS.reset), { ok: true, result: {} });
      const gone = await call(CHANNELS.reveal, recovered.result.ecdsa.handle, 'hex');
      assert.equal(gone.error.code, 'unknown_handle');
    } finally {
      await engine.close();
    }
  });

  it('passes operation errors on with their text and refuses malformed requests', async () => {
    const { engine, dialogs, call } = setup();
    try {
      dialogs.opens.push([fixture('new_bvn.json')]);
      const picked = await call(CHANNELS.pickInputs);
      const id = picked.result.inputs[0].id;

      const wrong = await call(CHANNELS.setMnemonic, id, PHRASES['new_x2q.json']);
      assert.equal(wrong.ok, true, 'a valid phrase is accepted; it fails at verify');
      const verified = await call(CHANNELS.verify);
      assert.equal(verified.ok, false);
      assert.equal(verified.error.code, 'wrong_mnemonic');
      assert.match(verified.error.message, /new_bvn\.json/);

      assert.equal((await call(CHANNELS.setMnemonic, id, 42)).error.code, BAD_REQUEST);
      assert.equal((await call(CHANNELS.recover, 'vault')).error.code, BAD_REQUEST);
      assert.equal((await call(CHANNELS.reveal, 'not-a-handle', 'hex')).error.code, BAD_REQUEST);
    } finally {
      await engine.close();
    }
  });

  it('reports a sidecar that stopped between requests once, then starts a new one', async () => {
    const { engine, dialogs, call } = setup();
    try {
      dialogs.opens.push([fixture('new_bvn.json')]);
      assert.equal((await call(CHANNELS.pickInputs)).ok, true);

      // As after the sidecar's idle timeout: it is gone while no request waits.
      const first = await engine.sidecar();
      first.kill('test');
      await first.exited;

      const told = await call(CHANNELS.verify);
      assert.equal(told.error.code, ENGINE_STOPPED, 'the page learns its files are gone');

      // The new session starts empty.
      const r = await call(CHANNELS.verify);
      assert.equal(r.error.code, 'no_inputs');
      assert.notEqual(await engine.sidecar(), first);
    } finally {
      await engine.close();
    }
  });

  it('adds every picked file or none, also past what one batch used to hold', async () => {
    const { engine, dialogs, call } = setup();
    const dir = join(workDir, 'many');
    mkdirSync(dir);
    const copies = Array.from({ length: 40 }, (_, i) => {
      const p = join(dir, `copy-${i}.json`);
      copyFileSync(fixture('new_bvn.json'), p);
      return p;
    });
    const notes = join(dir, 'notes.txt');
    writeFileSync(notes, 'hello');
    try {
      dialogs.opens.push([...copies, notes]);
      const refused = await call(CHANNELS.pickInputs);
      assert.equal(refused.error.code, 'unsupported_input');
      assert.equal((await call(CHANNELS.verify)).error.code, 'no_inputs', 'nothing was added');

      dialogs.opens.push(copies);
      const added = await call(CHANNELS.pickInputs);
      assert.equal(added.result.inputs.length, copies.length);

      dialogs.opens.push(Array.from({ length: MAX_FILES_PER_PICK + 1 }, (_, i) => join(dir, `x${i}.json`)));
      const tooMany = await call(CHANNELS.pickInputs);
      assert.equal(tooMany.error.code, TOO_MANY_FILES);
    } finally {
      await engine.close();
    }
  });

  it('sends requests that arrive together one at a time', async () => {
    const { engine, dialogs, call } = setup();
    try {
      dialogs.opens.push(Object.keys(PHRASES).map(fixture));
      const picked = await call(CHANNELS.pickInputs);
      await Promise.all(picked.result.inputs.map((input) => call(CHANNELS.setMnemonic, input.id, PHRASES[input.name])));
      const [verified, again] = await Promise.all([call(CHANNELS.verify), call(CHANNELS.verify)]);
      assert.equal(verified.ok, true);
      assert.equal(again.ok, true);
    } finally {
      await engine.close();
    }
  });

  it('reports a sidecar that cannot start as stopped', async () => {
    const engine = new Engine(join(workDir, 'missing-sidecar'));
    const table = handlers(engine, fakeDialogs(), { version: 'x', isolated: false });
    const r = await settle(table[CHANNELS.verify], []);
    assert.equal(r.error.code, ENGINE_STOPPED);
  });
});

describe('engine', () => {
  it('applies a cancel sent while the sidecar starts to the request that started it', async () => {
    let cancels = 0;
    const fake = {
      stopped: false,
      hello: () => new Promise((resolve) => setTimeout(() => resolve({ version: 1 }), 50)),
      cancel: async () => {
        cancels++;
        return { cancelled: true };
      },
      close: async () => {},
      kill: () => {},
    };
    const engine = new Engine('unused', {}, () => fake);
    const running = engine.run(async () => new Promise((resolve) => setTimeout(resolve, 100)));
    const answer = await engine.cancel();
    assert.deepEqual(answer, { cancelled: true });
    assert.equal(cancels, 1);
    await running;
  });
});
