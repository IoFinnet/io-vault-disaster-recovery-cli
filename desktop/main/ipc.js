// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// What the renderer may ask the main process for. Each channel maps to one sidecar operation, and
// the renderer never supplies a path: files are picked in native dialogs here (SR-24). Plain
// Node.js: the dialogs are passed in, so the handlers run under `node --test`.
//
// Every handler resolves with {ok: true, result} or {ok: false, error: {code, message, warnings}},
// because Electron passes only the message of a rejected invoke to the renderer.

import { existsSync } from 'node:fs';

import { MAX_REQUEST_BYTES, SidecarError, SidecarStopped } from '../sidecar/relay.js';

/** Channel names, shared with preload.cjs. */
export const CHANNELS = Object.freeze({
  info: 'dr:info',
  pickInputs: 'dr:pick-inputs',
  setMnemonic: 'dr:set-mnemonic',
  pickKeyFile: 'dr:pick-key-file',
  verify: 'dr:verify',
  recover: 'dr:recover',
  reveal: 'dr:reveal',
  exportKeystore: 'dr:export-keystore',
  cancel: 'dr:cancel',
  reset: 'dr:reset',
});

/** Error code when the sidecar stopped; the renderer starts over. */
export const ENGINE_STOPPED = 'engine_stopped';
/** Error code for a request the renderer should never send (wrong argument types). */
export const BAD_REQUEST = 'bad_request';
/** Error code when more files are picked than one add_inputs request takes. */
export const TOO_MANY_FILES = 'too_many_files';

/** Files one pick may add: one add_inputs request, so they are added all together or not at all. */
export const MAX_FILES_PER_PICK = 256;

const BACKUP_FILTERS = [{ name: 'Backup files', extensions: ['json', 'dr', 'zip'] }];
const KEY_FILTERS = [{ name: 'ML-KEM private key', extensions: ['pem'] }];
const KEYSTORE_FILTERS = [{ name: 'Wallet v3 keystore', extensions: ['json'] }];

/** An error the page shows as it is. */
class AppError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

/**
 * @typedef {object} Dialogs native dialogs; each resolves with null when the user cancels
 * @property {(o: {title: string, filters: object[], multi: boolean}) => Promise<string[] | null>} open
 * @property {(o: {title: string, filters: object[], defaultName: string}) => Promise<string | null>} save
 */

/**
 * @param {import('./engine.js').Engine} engine
 * @param {Dialogs} dialogs
 * @param {{version: string, isolated: boolean}} info
 * @returns {Record<string, (...args: unknown[]) => Promise<object>>} handlers by channel
 */
export function handlers(engine, dialogs, info) {
  const call = (fn) => engine.run(fn);
  return {
    [CHANNELS.info]: async () => ({ version: info.version, isolated: info.isolated, platform: process.platform }),

    [CHANNELS.pickInputs]: async () => {
      const paths = await dialogs.open({ title: 'Add backup files', filters: BACKUP_FILTERS, multi: true });
      if (!paths || paths.length === 0) return { inputs: [], warnings: [] };
      if (paths.length > MAX_FILES_PER_PICK) {
        throw new AppError(TOO_MANY_FILES, `Pick at most ${MAX_FILES_PER_PICK} files at a time; ${paths.length} were picked.`);
      }
      // One request: the sidecar adds every file or none, so the page and the sidecar never
      // disagree about which files are in. The envelope around the paths takes well under 1 KiB.
      if (Buffer.byteLength(JSON.stringify(paths)) > MAX_REQUEST_BYTES - 1024) {
        throw new AppError(TOO_MANY_FILES, 'The paths of the picked files are too long together. Pick fewer files at a time.');
      }
      const r = await call((s) => s.addInputs(paths));
      return { inputs: r.inputs, warnings: r.warnings ?? [] };
    },

    [CHANNELS.setMnemonic]: async (inputId, mnemonic) => {
      requireString(inputId, 'inputId');
      requireString(mnemonic, 'mnemonic');
      // The relay overwrites these bytes once they are sent. The string itself stays in the
      // renderer's and this process's heaps; keeping the phrase out of JS is BONY-3615.
      return call((s) => s.setMnemonic(inputId, new TextEncoder().encode(mnemonic)));
    },

    [CHANNELS.pickKeyFile]: async () => {
      const paths = await dialogs.open({ title: 'Add an ML-KEM private key file', filters: KEY_FILTERS, multi: false });
      if (!paths || paths.length === 0) return null;
      return call((s) => s.addKeyFile(paths[0]));
    },

    [CHANNELS.verify]: async () => call((s) => s.verify()),

    [CHANNELS.recover]: async (args) => {
      if (typeof args !== 'object' || args === null) throw new TypeError('args must be an object');
      const { vault, requestId, threshold } = args;
      return call((s) => s.recover({ vault, requestId, threshold }));
    },

    [CHANNELS.reveal]: async (handle, format) => call((s) => s.reveal(handle, format)),

    [CHANNELS.exportKeystore]: async (handle, password) => {
      requireString(password, 'password');
      const path = await dialogs.save({ title: 'Save the wallet v3 keystore', filters: KEYSTORE_FILTERS, defaultName: 'wallet.json' });
      if (!path) return null;
      // The save dialog offers to replace an existing file, but the sidecar never does (SR-25):
      // say so here rather than after the export is attempted.
      if (existsSync(path)) {
        throw new AppError('export_exists', 'That file already exists, and the app never replaces a file. Save under a new name.');
      }
      return call((s) => s.exportKeystore(handle, path, new TextEncoder().encode(password)));
    },

    [CHANNELS.cancel]: async () => engine.cancel(),

    [CHANNELS.reset]: async () => call((s) => s.reset()),
  };
}

/**
 * Runs a handler and wraps its outcome for the renderer. Only operation errors and the app's own
 * errors keep their text; anything else gets a fixed one, so no internal detail reaches the page.
 */
export async function settle(handler, args) {
  try {
    return { ok: true, result: await handler(...args) };
  } catch (err) {
    if (err instanceof SidecarError) {
      return { ok: false, error: { code: err.code, message: err.message, warnings: err.warnings ?? [] } };
    }
    if (err instanceof AppError) {
      return { ok: false, error: { code: err.code, message: err.message, warnings: [] } };
    }
    if (err instanceof SidecarStopped) {
      return { ok: false, error: { code: ENGINE_STOPPED, message: 'The recovery engine stopped and forgot the files. Add them again to start over.', warnings: [] } };
    }
    if (err instanceof TypeError || err instanceof RangeError) {
      return { ok: false, error: { code: BAD_REQUEST, message: 'The app sent an invalid request.', warnings: [] } };
    }
    return { ok: false, error: { code: 'internal', message: 'Something went wrong in the app.', warnings: [] } };
  }
}

function requireString(value, name) {
  if (typeof value !== 'string') throw new TypeError(`${name} must be a string`);
}
