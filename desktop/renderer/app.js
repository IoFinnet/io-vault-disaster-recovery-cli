// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The skeleton page's logic: add files, enter phrases, check backups, recover one vault, show or
// export a key. Every call goes through window.dr; text from files and the sidecar is set with
// textContent only, never parsed as HTML.

'use strict';

(() => {
  const dr = window.dr;
  const logic = window.drLogic;
  const $ = (id) => document.getElementById(id);
  let recovered = null; // the latest recover result: public data and handles
  let expiry = null; // timer that clears the result when its handles expire
  let keyFiles = 0;
  let busy = 0; // requests running; the controls stay disabled until all are done

  function el(tag, text, attrs = {}) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    return node;
  }

  function showError(error) {
    $('error').textContent = error ? error.message : '';
    $('error').hidden = !error;
    showWarnings(error?.warnings);
  }

  function showWarnings(warnings) {
    const list = $('warnings');
    list.replaceChildren(...(warnings ?? []).map((w) => el('li', w.message)));
    list.hidden = list.children.length === 0;
  }

  // Every control but Cancel is disabled while a request runs, so the page never sends a second
  // one (the main process would queue it, but the page's state would race).
  function setBusy(on, cancellable) {
    busy += on ? 1 : -1;
    document.querySelectorAll('button, input').forEach((c) => (c.disabled = busy > 0 && c.id !== 'cancel'));
    $('cancel').hidden = !(busy > 0 && cancellable);
  }

  // Calls the main process and shows its error, if any. Resolves with the result or undefined.
  // op names the request; one that makes the sidecar drop its keys clears the shown result first.
  async function run(call, { op, cancellable = false } = {}) {
    if (busy > 0) return undefined;
    showError(null);
    if (logic.invalidatesResult(op)) clearResult();
    setBusy(true, cancellable);
    try {
      const r = await call();
      if (!r.ok) {
        showError(r.error);
        if (r.error.code === 'engine_stopped') clearAll();
        return undefined;
      }
      if (r.result?.warnings) showWarnings(r.result.warnings);
      return r.result;
    } finally {
      setBusy(false);
    }
  }

  function clearAll() {
    $('inputs').tBodies[0].replaceChildren();
    $('inputs').hidden = true;
    $('key-count').textContent = '';
    keyFiles = 0;
    clearVaults();
  }

  function clearVaults() {
    $('vaults').tBodies[0].replaceChildren();
    $('vaults').hidden = true;
    clearResult();
  }

  function clearResult() {
    clearTimeout(expiry);
    recovered = null;
    $('public').replaceChildren();
    $('secret').textContent = '';
    $('secret').hidden = true;
    $('ks-password').value = '';
    $('result').hidden = true;
  }

  function addInputRows(inputs) {
    const body = $('inputs').tBodies[0];
    for (const input of inputs) {
      const row = el('tr');
      row.append(el('td', input.source ? `${input.name} (in ${input.source})` : input.name), el('td', input.kind));
      const cell = el('td');
      if (input.needsMnemonic) {
        const field = el('input', undefined, { type: 'password', autocomplete: 'off', class: 'phrase', placeholder: '24 words' });
        const status = el('span', '', { class: 'muted' });
        field.addEventListener('change', async () => {
          const phrase = field.value;
          field.value = '';
          if (!phrase.trim()) return;
          if ((await run(() => dr.setMnemonic(input.id, phrase), { op: 'setMnemonic' })) !== undefined) {
            status.textContent = 'phrase set';
            clearVaults();
          }
        });
        cell.append(field, status);
      } else {
        cell.append(el('span', 'decrypted with a key file', { class: 'muted' }));
      }
      row.append(cell);
      body.append(row);
    }
    $('inputs').hidden = body.children.length === 0;
  }

  function showVaults(vaults) {
    const body = $('vaults').tBodies[0];
    body.replaceChildren();
    for (const v of vaults) {
      const row = el('tr');
      const threshold = el('input', undefined, { type: 'number', min: '1', max: '1000', value: String(v.threshold || '') });
      let edited = false;
      threshold.addEventListener('input', () => (edited = true));
      const recover = el('button', 'Recover', { type: 'button' });
      recover.addEventListener('click', async () => {
        const args = logic.recoverArgs(v.id, { value: threshold.value, edited });
        // No Cancel: the pipeline cannot stop a recovery halfway (the sidecar sees a cancel only
        // before the decode and before the reconstruction), so the button would promise too much.
        const r = await run(() => dr.recover(args), { op: 'recover' });
        if (r) showResult(r);
      });
      const thresholdCell = el('td');
      thresholdCell.append(threshold);
      const action = el('td');
      action.append(recover);
      row.append(el('td', v.name ? `${v.name} (${v.id})` : v.id), thresholdCell, el('td', String(v.shares)), el('td', v.curves.join(', ')), action);
      body.append(row);
    }
    $('vaults').hidden = vaults.length === 0;
    if (vaults.length === 0) showError({ message: 'The backup files hold no vault.' });
  }

  function showResult(r) {
    clearResult();
    recovered = r;
    const rows = [
      ['Vault', r.vault],
      ['Threshold', String(r.threshold)],
      ['ECDSA public key', r.ecdsa.publicKey],
      ['Ethereum address', r.ecdsa.ethereumAddress],
    ];
    if (r.eddsa) {
      rows.push(['EdDSA public key', r.eddsa.publicKey]);
      if (r.eddsa.xrplAddress) rows.push(['XRPL address', r.eddsa.xrplAddress]);
      if (r.eddsa.solanaAddress) rows.push(['Solana address', r.eddsa.solanaAddress]);
    }
    $('public').replaceChildren(...rows.flatMap(([k, v]) => [el('dt', k), el('dd', v)]));
    document.querySelectorAll('[data-reveal="eddsa"]').forEach((b) => (b.hidden = !r.eddsa));
    $('result').hidden = false;
    // The sidecar forgets the keys when their handles expire; so does the page, shown key included.
    expiry = setTimeout(() => {
      clearResult();
      showWarnings([{ message: 'The recovered keys were cleared when they expired. Recover the vault again to see them.' }]);
    }, r.expiresInSeconds * 1000);
  }

  async function init() {
    const info = await dr.info();
    if (info.ok) {
      $('info').textContent = `Recovery tool ${info.result.version} on ${info.result.platform}`;
      $('unisolated').hidden = info.result.isolated;
    }

    $('add-inputs').addEventListener('click', async () => {
      const r = await run(() => dr.pickInputs(), { op: 'pickInputs', cancellable: true });
      if (r && r.inputs.length) {
        addInputRows(r.inputs);
        clearVaults();
      }
    });

    $('add-key').addEventListener('click', async () => {
      const r = await run(() => dr.pickKeyFile(), { op: 'pickKeyFile' });
      if (r) {
        keyFiles += 1;
        $('key-count').textContent = `${keyFiles} key file${keyFiles === 1 ? '' : 's'} added`;
        clearVaults();
      }
    });

    $('verify').addEventListener('click', async () => {
      const r = await run(() => dr.verify(), { op: 'verify', cancellable: true });
      if (r) showVaults(r.vaults);
    });

    $('cancel').addEventListener('click', () => dr.cancel());

    document.querySelectorAll('[data-reveal]').forEach((button) => {
      button.addEventListener('click', async () => {
        if (!recovered) return;
        const key = recovered[button.dataset.reveal];
        const r = await run(() => dr.reveal(key.handle, button.dataset.format));
        if (r) {
          $('secret').textContent = r.secret;
          $('secret').hidden = false;
        }
      });
    });

    $('export').addEventListener('click', async () => {
      if (!recovered) return;
      const password = $('ks-password').value;
      if (!password) {
        showError({ message: 'Enter a password for the keystore file.' });
        return;
      }
      const r = await run(() => dr.exportKeystore(recovered.ecdsa.handle, password));
      if (r) {
        $('ks-password').value = '';
        showWarnings([{ message: `Saved ${r.path}` }]);
      }
    });

    $('reset').addEventListener('click', async () => {
      if ((await run(() => dr.reset(), { op: 'reset' })) !== undefined) clearAll();
    });
  }

  init();
})();
