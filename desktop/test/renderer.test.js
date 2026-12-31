// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The page's script against a minimal DOM and a scripted window.dr: what stays on screen after a
// request that makes the sidecar drop its keys, and which threshold a recovery sends.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const here = join(dirname(fileURLToPath(import.meta.url)), '..', 'renderer');

class El {
  constructor(doc, tag, attrs = {}) {
    this.doc = doc;
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.listeners = {};
    this.dataset = {};
    this.attrs = {};
    this.hidden = false;
    this.disabled = false;
    this.textContent = '';
    this.value = '';
    for (const [k, v] of Object.entries(attrs)) this.setAttribute(k, v);
    doc.all.push(this);
  }
  setAttribute(k, v) {
    this.attrs[k] = v;
    if (k === 'value') this.value = v;
    if (k.startsWith('data-')) this.dataset[k.slice(5)] = v;
  }
  append(...c) {
    this.children.push(...c);
  }
  replaceChildren(...c) {
    this.children = c;
  }
  get tBodies() {
    this.body ??= new El(this.doc, 'tbody');
    return [this.body];
  }
  addEventListener(type, fn) {
    (this.listeners[type] ??= []).push(fn);
  }
  async fire(type) {
    for (const fn of this.listeners[type] ?? []) await fn();
  }
  // Every element below this one, depth first.
  *descendants() {
    for (const c of [...(this.body ? [this.body] : []), ...this.children]) {
      yield c;
      yield* c.descendants();
    }
  }
}

function page(responses) {
  const doc = { all: [], ids: {} };
  const byId = (id, tag = 'div', attrs) => (doc.ids[id] = new El(doc, tag, attrs));
  for (const id of ['info', 'unisolated', 'error', 'warnings', 'key-count', 'result', 'public', 'secret']) byId(id);
  for (const id of ['add-inputs', 'add-key', 'verify', 'cancel', 'export', 'reset']) byId(id, 'button');
  byId('inputs', 'table');
  byId('vaults', 'table');
  byId('ks-password', 'input');
  const reveal = [
    new El(doc, 'button', { 'data-reveal': 'ecdsa', 'data-format': 'hex' }),
    new El(doc, 'button', { 'data-reveal': 'eddsa', 'data-format': 'hex' }),
  ];
  doc.getElementById = (id) => doc.ids[id];
  doc.createElement = (tag) => new El(doc, tag);
  doc.querySelectorAll = (sel) => {
    if (sel === 'button, input') return doc.all.filter((e) => e.tagName === 'BUTTON' || e.tagName === 'INPUT');
    if (sel === '[data-reveal]') return reveal;
    const m = sel.match(/^\[data-reveal="(\w+)"\]$/);
    if (m) return reveal.filter((b) => b.dataset.reveal === m[1]);
    throw new Error(`selector ${sel}`);
  };

  const calls = [];
  const dr = new Proxy(
    {},
    {
      get: (_t, name) => async (...args) => {
        calls.push({ name, args });
        const r = responses[name];
        return typeof r === 'function' ? r(...args) : r;
      },
    },
  );
  // The page sets a timer for the keys' expiry; an unref'd one does not keep the test running.
  const timer = (fn, ms) => setTimeout(fn, ms).unref();
  const ctx = vm.createContext({ document: doc, setTimeout: timer, clearTimeout, Number, Object });
  ctx.window = ctx;
  ctx.dr = dr;
  for (const file of ['logic.js', 'app.js']) vm.runInContext(readFileSync(join(here, file), 'utf8'), ctx, { filename: file });
  return { doc, ids: doc.ids, reveal, calls, responses };
}

const VAULT = { id: 'v1', name: 'Treasury', threshold: 3, shares: 3, curves: ['secp256k1'] };
const RECOVERED = {
  vault: 'v1',
  threshold: 3,
  ecdsa: { handle: 'a'.repeat(32), publicKey: '02' + '1'.repeat(64), ethereumAddress: '0x' + 'b'.repeat(40) },
  expiresInSeconds: 300,
};
const ok = (result) => ({ ok: true, result });
const tick = () => new Promise((r) => setImmediate(r));

async function recoveredPage(more = {}) {
  const p = page({
    info: ok({ version: 't', platform: 'linux', isolated: true }),
    verify: ok({ vaults: [VAULT], warnings: [] }),
    recover: ok(RECOVERED),
    reveal: ok({ secret: 'c'.repeat(64) }),
    exportKeystore: ok({ path: '/tmp/wallet.json' }),
    ...more,
  });
  await tick();
  await p.ids.verify.fire('click');
  const recoverButton = [...p.ids.vaults.descendants()].find((e) => e.tagName === 'BUTTON');
  await recoverButton.fire('click');
  await p.reveal[0].fire('click');
  p.ids['ks-password'].value = 'typed password';
  return { ...p, recoverButton };
}

function assertNoResult(p) {
  assert.equal(p.ids.result.hidden, true, 'the result is hidden');
  assert.equal(p.ids.secret.textContent, '', 'the revealed key is gone');
  assert.equal(p.ids.secret.hidden, true);
  assert.equal(p.ids['ks-password'].value, '', 'the password is gone');
  assert.deepEqual(p.ids.public.children, [], 'the public data is gone');
}

describe('the page', () => {
  it('shows a recovered key, then clears it when verify runs again', async () => {
    const p = await recoveredPage();
    assert.equal(p.ids.result.hidden, false);
    assert.equal(p.ids.secret.textContent, 'c'.repeat(64));
    await p.ids.verify.fire('click');
    assertNoResult(p);
    // The export button would use a handle the sidecar forgot: nothing is left to export.
    await p.ids.export.fire('click');
    assert.equal(p.calls.filter((c) => c.name === 'exportKeystore').length, 0);
  });

  it('clears the previous result when another recovery fails', async () => {
    const p = await recoveredPage();
    p.responses.recover = { ok: false, error: { code: 'not_enough_shares', message: 'no', warnings: [] } };
    await p.recoverButton.fire('click');
    assertNoResult(p);
    assert.equal(p.ids.error.textContent, 'no');
  });

  it('sends a threshold only when the user typed one', async () => {
    const p = await recoveredPage();
    const field = [...p.ids.vaults.descendants()].find((e) => e.tagName === 'INPUT');
    assert.equal(field.value, '3', 'the field shows what verify found');
    const recovers = p.calls.filter((c) => c.name === 'recover');
    // The page's objects come from its own context: compare them as JSON.
    assert.equal(JSON.stringify(recovers[0].args), JSON.stringify([{ vault: 'v1' }]), 'an untouched field sends no override');

    field.value = '2';
    await field.fire('input');
    await p.recoverButton.fire('click');
    const last = p.calls.filter((c) => c.name === 'recover').at(-1);
    assert.equal(JSON.stringify(last.args), JSON.stringify([{ vault: 'v1', threshold: 2 }]));
  });
});
