// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The Electron main process's end of the sidecar protocol (docs/sidecar-protocol.md). It starts the
// Go sidecar, frames requests, checks every response against the protocol, and kills the sidecar on
// anything unexpected: a malformed, oversized, unrequested or late response.
//
// The main process only relays. Each method maps to one sidecar operation (SR-14); there is no
// generic "send this message" entry point. Plain Node.js, no dependencies, so it runs unchanged in
// the Electron main process and under `node --test`.

import { spawn } from 'node:child_process';
import { isAbsolute } from 'node:path';

export const PROTOCOL_VERSION = 1;
export const MAX_REQUEST_BYTES = 64 * 1024;
export const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const MAX_ID = 2 ** 31 - 1;
const MAX_SECRET_BYTES = 1024;
// Input ids, key file ids and handles: 16 random bytes in lowercase hex.
const ID_RE = /^[0-9a-f]{32}$/;
// Longest error or warning text, and code, the relay accepts from the sidecar.
const MAX_TEXT = 4096;
const MAX_CODE = 64;
// How long close() waits for the sidecar to exit: longer than the sidecar's own 5 s wait for a
// running request, so the sidecar's clean exit path is not cut short.
export const CLOSE_GRACE_MS = 10 * 1000;

/** Timeouts in milliseconds, as in docs/sidecar-protocol.md. */
export const TIMEOUTS = Object.freeze({
  long: 10 * 60 * 1000, // add_inputs, verify and recover: they read and decrypt the backups
  short: 30 * 1000, // every other request, cancel included
});

const LONG_OPS = new Set(['add_inputs', 'verify', 'recover']);

/** Protocol error codes: after one of these the sidecar has exited. */
export const PROTOCOL_ERROR_CODES = Object.freeze([
  'bad_frame',
  'bad_json',
  'bad_envelope',
  'unsupported_version',
  'unknown_op',
  'bad_args',
  'out_of_order',
]);

/** Operation error codes: the request failed and the session continues. */
export const OPERATION_ERROR_CODES = Object.freeze([
  'bad_path',
  'unsupported_input',
  'input_limit',
  'unknown_input',
  'mnemonic_not_needed',
  'invalid_mnemonic',
  'wrong_mnemonic',
  'mnemonic_required',
  'bad_key_file',
  'key_required',
  'wrong_key',
  'no_inputs',
  'unknown_vault',
  'not_enough_shares',
  'threshold_required',
  'ambiguous_reshare',
  'key_mismatch',
  'unknown_handle',
  'export_exists',
  'export_failed',
  'cancelled',
  'internal',
]);

/**
 * An operation error: the request could not be done and the session continues. `code` is one of
 * OPERATION_ERROR_CODES.
 */
export class SidecarError extends Error {
  constructor(code, message, warnings) {
    super(message);
    this.name = 'SidecarError';
    this.code = code;
    this.warnings = warnings ?? [];
  }
}

/**
 * The sidecar is gone: it exited, was killed for a protocol violation or a timeout, answered a
 * protocol error, or was closed. Start a new one to go on.
 */
export class SidecarStopped extends Error {
  constructor(reason) {
    super(reason);
    this.name = 'SidecarStopped';
  }
}

/**
 * The environment the sidecar gets by default: nothing, except what Windows needs to start a
 * process and, when given, the directory for the sidecar's temporary files. No secret ever goes
 * in the environment or in `args` (SR-28).
 *
 * Without `tempDir` Go's temp directory is /tmp on Linux and macOS, which the sidecar cannot write
 * inside the macOS App Sandbox, and the Windows directory on Windows, which a user cannot write.
 *
 * @param {string} [tempDir] absolute path of a directory the sidecar can write and only the user
 *   can read; passed as TMPDIR, or as TMP and TEMP on Windows
 */
export function defaultEnv(tempDir) {
  const win = process.platform === 'win32';
  const env = win ? { SystemRoot: process.env.SystemRoot ?? 'C:\\Windows' } : {};
  if (tempDir !== undefined) {
    checkPath(tempDir, 'tempDir');
    if (!isAbsolute(tempDir)) throw new RangeError('tempDir must be an absolute path');
    if (win) {
      env.TMP = tempDir;
      env.TEMP = tempDir;
    } else {
      env.TMPDIR = tempDir;
    }
  }
  return env;
}

/**
 * Starts the sidecar executable at `path` with stdin and stdout as pipes, without a shell. stderr
 * carries developer diagnostics only and is drained so the sidecar never blocks on it. The
 * environment is `env` if given, else defaultEnv(tempDir).
 *
 * @param {string} path
 * @param {{args?: string[], env?: Record<string, string>, tempDir?: string,
 *          onStderr?: (chunk: Buffer) => void, timeouts?: {long: number, short: number}}} [options]
 */
export function startSidecar(path, options = {}) {
  const child = spawn(path, options.args ?? [], {
    stdio: ['pipe', 'pipe', 'pipe'],
    shell: false,
    windowsHide: true,
    env: options.env ?? defaultEnv(options.tempDir),
  });
  child.stderr.on('data', options.onStderr ?? (() => {}));
  return new Sidecar(child, options.timeouts ?? TIMEOUTS);
}

export class Sidecar {
  #child;
  #timeouts;
  #nextId = 1;
  #helloSent = false;
  #pending = null; // the request waiting for its answer: {id, op, resolve, reject, timer, check}
  #cancels = new Map(); // cancels waiting for their answer, by id: {id, target, promise, ...}
  #header = Buffer.alloc(4);
  #headerFilled = 0;
  #frame = null; // the body being received, allocated once its length is known
  #frameFilled = 0;
  #stopped = null; // SidecarStopped once the sidecar is gone or closed
  #exited;
  #resolveExited;
  #killSent = false;
  #lastCancelledId = 0; // the last request answered 'cancelled', to check its cancel's answer

  /**
   * @param {import('node:child_process').ChildProcess} child a started sidecar, stdio piped
   * @param {{long: number, short: number}} timeouts
   */
  constructor(child, timeouts = TIMEOUTS) {
    this.#child = child;
    this.#timeouts = timeouts;
    this.#exited = new Promise((resolve) => {
      this.#resolveExited = resolve;
    });
    child.stdout.on('data', (chunk) => this.#onData(chunk));
    // 'close' comes after 'exit' and after stdout has ended, so a last response (a protocol error,
    // say) is read before the session is marked as stopped.
    child.once('close', (code, signal) => {
      this.#stop(`the sidecar exited (code ${code}, signal ${signal})`);
      this.#resolveExited({ code, signal });
    });
    child.on('error', (err) => {
      if (child.pid === undefined) {
        // It never started. 'close' may follow or not; resolve here either way.
        this.#stop(`the sidecar could not be run: ${err.message}`);
        this.#resolveExited({ code: null, signal: null, error: err });
        return;
      }
      // A failed kill lands here too: stop, close stdin so the sidecar clears its secrets and exits
      // on its own (SR-18), and let close() try the kill again.
      this.#killSent = false;
      this.#stop(`the sidecar failed: ${err.message}`);
      try {
        child.stdin.end();
      } catch {
        // already closed
      }
    });
    // The sidecar closed its end: it is exiting. Kill it to be sure, and let 'close' stop the
    // session once stdout is drained, so its last response (a protocol error, say) is still read.
    child.stdin.on('error', () => this.#forceKill());
    child.stdout.on('error', (err) => this.#kill(`reading from the sidecar failed: ${err.message}`));
    child.stderr.on('error', () => {});
  }

  /** Resolves with {code, signal} once the process has exited and its output has been read. */
  get exited() {
    return this.#exited;
  }

  /** True once the sidecar has exited, been killed, or been closed. */
  get stopped() {
    return this.#stopped !== null;
  }

  hello() {
    return this.#request('hello', () => ({ versions: [PROTOCOL_VERSION] }), checkHello, false);
  }

  /** @param {string[]} paths absolute paths from a native open dialog (SR-24) */
  addInputs(paths) {
    return guard(() => {
      if (!Array.isArray(paths) || paths.length < 1 || paths.length > MAX_PATHS) {
        throw new RangeError(`paths must hold 1 to ${MAX_PATHS} paths`);
      }
      // Array.from turns holes into undefined, which the check then refuses; forEach would skip them.
      const list = Array.from(paths);
      list.forEach((p) => checkPath(p, 'path'));
      return this.#request('add_inputs', () => ({ paths: list }), checkAddInputs);
    });
  }

  /**
   * @param {string} inputId
   * @param {Uint8Array} mnemonic the phrase's UTF-8 bytes; overwritten with zeros once sent
   */
  setMnemonic(inputId, mnemonic) {
    return guard(() => {
      checkId(inputId, 'inputId');
      checkSecret(mnemonic, 'mnemonic');
      return this.#request('set_mnemonic', () => ({ input: inputId, mnemonic: takeSecret(mnemonic) }), checkEmpty);
    });
  }

  /** @param {string} path from a native open dialog */
  addKeyFile(path) {
    return guard(() => {
      checkPath(path, 'path');
      return this.#request('add_key_file', () => ({ path }), checkAddKeyFile);
    });
  }

  verify() {
    return this.#request('verify', () => ({}), checkVerify);
  }

  /** @param {{vault: string, requestId?: string, threshold?: number}} args */
  recover(args) {
    return guard(() => {
      const { vault, requestId, threshold } = args ?? {};
      checkAscii(vault, 'vault');
      const out = { vault };
      if (requestId !== undefined && requestId !== null) {
        checkAscii(requestId, 'requestId');
        out.requestId = requestId;
      }
      if (threshold !== undefined && threshold !== null) {
        if (!Number.isInteger(threshold) || threshold < 1 || threshold > MAX_THRESHOLD) {
          throw new RangeError(`threshold must be an integer from 1 to ${MAX_THRESHOLD}`);
        }
        out.threshold = threshold;
      }
      return this.#request('recover', () => out, (r) => checkRecover(r, vault));
    });
  }

  /**
   * @param {string} handle
   * @param {'hex'|'wif_mainnet'|'wif_testnet'} format
   */
  reveal(handle, format) {
    return guard(() => {
      checkId(handle, 'handle');
      if (!REVEAL_FORMATS.includes(format)) throw new RangeError(`format must be one of ${REVEAL_FORMATS.join(', ')}`);
      return this.#request('reveal', () => ({ handle, format }), checkReveal);
    });
  }

  /**
   * @param {string} handle
   * @param {string} path from a native save dialog
   * @param {Uint8Array} password UTF-8 bytes; overwritten with zeros once sent
   */
  exportKeystore(handle, path, password) {
    return guard(() => {
      checkId(handle, 'handle');
      checkPath(path, 'path');
      checkSecret(password, 'password');
      return this.#request('export', () => ({ handle, format: 'keystore_v3', path, password: takeSecret(password) }), (r) =>
        checkExport(r, path),
      );
    });
  }

  reset() {
    return this.#request('reset', () => ({}), checkEmpty);
  }

  /**
   * Asks the sidecar to stop the request waiting for its answer. Resolves with the sidecar's
   * {cancelled}: true if it was still running, false if it had already finished. The request's own
   * promise then settles as usual, with a 'cancelled' error if it stopped. Resolves with
   * {cancelled: false} at once when no request is waiting. A second call for the same request
   * returns the first call's promise, or once that is answered, the same answer without asking
   * again.
   */
  cancel() {
    if (this.#stopped) return handled(Promise.reject(this.#stopped));
    if (!this.#pending) return Promise.resolve({ cancelled: false });
    // Already answered: the request has finished and its answer is on its way (false), or it is
    // stopping (true). Asking again would only race that answer.
    if (this.#pending.cancelState === 'false') return Promise.resolve({ cancelled: false });
    if (this.#pending.cancelState === 'true') return Promise.resolve({ cancelled: true });
    const target = this.#pending.id;
    for (const c of this.#cancels.values()) {
      if (c.target === target) return c.promise;
    }
    let frame;
    let id;
    try {
      ({ frame, id } = this.#encode('cancel', () => ({ request: target })));
    } catch (err) {
      return handled(Promise.reject(err));
    }
    this.#pending.cancelState = 'sent';
    let slot;
    const promise = new Promise((resolve, reject) => {
      const ms = this.#timeouts.short;
      const timer = setTimeout(() => this.#kill(`cancel got no answer within ${ms} ms`), ms);
      slot = { id, op: 'cancel', target, resolve, reject, timer, check: checkCancel, errorsAllowed: false };
    });
    slot.promise = promise;
    // A Cancel button may call this without awaiting it; a later stop must not raise an unhandled
    // rejection. Callers that await still see the rejection.
    handled(promise);
    this.#cancels.set(id, slot);
    this.#send(frame);
    return promise;
  }

  /**
   * Ends the session: closes stdin, which makes the sidecar clear its secrets and exit (SR-18), and
   * kills it if it has not exited within `graceMs`. Requests still waiting are rejected.
   */
  async close(graceMs = CLOSE_GRACE_MS) {
    const running = this.#child.exitCode === null && this.#child.signalCode === null && this.#child.pid !== undefined;
    this.#stop('the sidecar was closed');
    if (running) {
      this.#child.stdin.end();
    }
    const timer = setTimeout(() => this.#forceKill(), graceMs);
    try {
      return await this.#exited;
    } finally {
      clearTimeout(timer);
    }
  }

  /** Kills the sidecar at once. Its memory, keys included, goes with the process. */
  kill(reason = 'killed by the main process') {
    this.#kill(reason);
  }

  /**
   * Sends one request. Nothing is taken (no id, no slot) until the request has been built and
   * encoded, so a request refused here, or one whose arguments cannot be encoded, leaves the
   * session as it was. A secret is checked (checkSecret) before it gets here, so the only refusals
   * after it is wiped are a frame over 64 KiB, which a secret of at most 1 KiB cannot cause.
   */
  #request(op, buildArgs, checkResult, errorsAllowed = true) {
    if (this.#stopped) return Promise.reject(this.#stopped);
    if (op === 'hello' ? this.#helloSent : !this.#helloSent) {
      return Promise.reject(new Error(op === 'hello' ? 'hello was already sent' : `${op} called before hello`));
    }
    if (this.#pending) {
      // The UI must wait for each answer; a second request would make the sidecar stop.
      return Promise.reject(new Error(`${op} called while ${this.#pending.op} is running`));
    }
    let frame;
    let id;
    try {
      ({ frame, id } = this.#encode(op, buildArgs));
    } catch (err) {
      return Promise.reject(err);
    }
    if (op === 'hello') this.#helloSent = true;
    const promise = new Promise((resolve, reject) => {
      const ms = LONG_OPS.has(op) ? this.#timeouts.long : this.#timeouts.short;
      const timer = setTimeout(() => this.#kill(`${op} got no answer within ${ms} ms`), ms);
      this.#pending = { id, op, resolve, reject, timer, check: checkResult, errorsAllowed };
    });
    this.#send(frame);
    return promise;
  }

  // Builds one request frame with the next id, which is used up only if this succeeds: the
  // sidecar requires ids that go up by exactly one.
  #encode(op, buildArgs) {
    if (this.#nextId > MAX_ID) throw new Error('request ids are used up; start a new sidecar');
    const id = this.#nextId;
    const body = Buffer.from(JSON.stringify({ v: PROTOCOL_VERSION, id, op, args: buildArgs() }), 'utf8');
    if (body.length > MAX_REQUEST_BYTES) {
      body.fill(0);
      throw new Error(`${op} request is larger than ${MAX_REQUEST_BYTES} bytes`);
    }
    const frame = Buffer.alloc(4 + body.length);
    frame.writeUInt32BE(body.length, 0);
    body.copy(frame, 4);
    body.fill(0);
    this.#nextId++;
    return { frame, id };
  }

  // The frame may hold a secret (a mnemonic or password, base64); overwrite it once written.
  #send(frame) {
    this.#child.stdin.write(frame, () => frame.fill(0));
  }

  // Reads frames into a buffer allocated once per frame, and overwrites every chunk once copied, so
  // a revealed key split across reads leaves fewer copies behind. This is best effort: the parsed
  // JSON holds the key in a string that cannot be overwritten (risk R1), and Node's own read
  // buffers are out of reach.
  #onData(chunk) {
    let off = 0;
    while (off < chunk.length && !this.#stopped) {
      if (this.#frame === null) {
        const n = Math.min(4 - this.#headerFilled, chunk.length - off);
        chunk.copy(this.#header, this.#headerFilled, off, off + n);
        this.#headerFilled += n;
        off += n;
        if (this.#headerFilled < 4) break;
        const len = this.#header.readUInt32BE(0);
        this.#headerFilled = 0;
        if (len < 2 || len > MAX_RESPONSE_BYTES) {
          this.#kill(`response length ${len} is outside 2 to ${MAX_RESPONSE_BYTES} bytes`);
          break;
        }
        this.#frame = Buffer.alloc(len);
        this.#frameFilled = 0;
        continue;
      }
      const n = Math.min(this.#frame.length - this.#frameFilled, chunk.length - off);
      chunk.copy(this.#frame, this.#frameFilled, off, off + n);
      this.#frameFilled += n;
      off += n;
      if (this.#frameFilled === this.#frame.length) {
        const body = this.#frame;
        this.#frame = null;
        let msg;
        try {
          msg = JSON.parse(utf8Strict.decode(body));
        } catch {
          msg = undefined;
        }
        body.fill(0); // may hold a revealed key
        if (msg === undefined) {
          this.#kill('response is not valid UTF-8 JSON');
          break;
        }
        this.#onMessage(msg);
      }
    }
    chunk.fill(0);
  }

  #onMessage(msg) {
    const problem = checkResponse(msg);
    if (problem) {
      this.#kill(`malformed response: ${problem}`);
      return;
    }
    if (msg.id === 0) {
      // Only a protocol error, found before the sidecar could read the request's id, has id 0.
      if (msg.ok || !PROTOCOL_ERROR_CODES.includes(msg.error.code)) {
        this.#kill('malformed response: id 0 on a response that is not a protocol error');
        return;
      }
      this.#kill(`the sidecar stopped: ${msg.error.code}: ${msg.error.message}`);
      return;
    }

    let target;
    if (this.#cancels.has(msg.id)) {
      target = this.#cancels.get(msg.id);
      this.#cancels.delete(msg.id);
    } else if (this.#pending?.id === msg.id) {
      target = this.#pending;
      this.#pending = null;
    } else {
      const why = !msg.ok && PROTOCOL_ERROR_CODES.includes(msg.error.code) ? ` (${msg.error.code}: ${msg.error.message})` : '';
      this.#kill(`response for request ${msg.id}, which is not waiting for one${why}`);
      return;
    }
    clearTimeout(target.timer);

    // Answers about cancelling must fit together: `true` only while the request still waits, and a
    // 'cancelled' error only for a request a cancel was sent for and not answered `false`.
    if (target.op === 'cancel' && msg.ok && typeof msg.result.cancelled === 'boolean') {
      if (this.#pending?.id === target.target) {
        this.#pending.cancelState = msg.result.cancelled ? 'true' : 'false';
      } else if (msg.result.cancelled) {
        this.#kill('malformed response: cancel answered true for a request already answered');
        target.reject(this.#stopped);
        return;
      } else if (this.#lastCancelledId === target.target) {
        this.#kill('malformed response: cancel answered false for a request that stopped as cancelled');
        target.reject(this.#stopped);
        return;
      }
    }
    if (target.op !== 'cancel' && !msg.ok && msg.error.code === 'cancelled') {
      if (target.cancelState !== 'sent' && target.cancelState !== 'true') {
        this.#kill(`malformed response: ${target.op} answered cancelled without being cancelled`);
        target.reject(this.#stopped);
        return;
      }
      this.#lastCancelledId = target.id;
    }

    if (msg.ok) {
      const result = target.check(msg.result);
      if (typeof result === 'string') {
        this.#kill(`malformed result: ${result}`);
        target.reject(this.#stopped);
        return;
      }
      target.resolve(msg.warnings ? Object.assign(result, { warnings: msg.warnings }) : result);
      return;
    }
    if (PROTOCOL_ERROR_CODES.includes(msg.error.code)) {
      // The sidecar exits after a protocol error; make sure of it. The request that caused it was
      // taken off its slot above, so it is rejected here, not by #stop.
      this.#kill(`the sidecar stopped: ${msg.error.code}: ${msg.error.message}`);
      target.reject(this.#stopped);
      return;
    }
    if (!target.errorsAllowed) {
      // hello and cancel are always answered with a result.
      this.#kill(`malformed response: ${target.op} answered ${msg.error.code}`);
      target.reject(this.#stopped);
      return;
    }
    target.reject(new SidecarError(msg.error.code, msg.error.message, msg.warnings));
  }

  #kill(reason) {
    this.#stop(reason); // first, so a failing kill does not replace the reason
    this.#forceKill();
  }

  #forceKill() {
    const c = this.#child;
    if (this.#killSent || c.pid === undefined || c.exitCode !== null || c.signalCode !== null) return;
    this.#killSent = true;
    try {
      c.kill('SIGKILL'); // TerminateProcess on Windows
    } catch {
      this.#killSent = false; // close() tries again
    }
  }

  #stop(reason) {
    if (this.#stopped) return;
    this.#stopped = new SidecarStopped(reason);
    this.#frame?.fill(0);
    this.#frame = null;
    this.#header.fill(0);
    this.#headerFilled = 0;
    for (const p of [this.#pending, ...this.#cancels.values()]) {
      if (p) {
        clearTimeout(p.timer);
        p.reject(this.#stopped);
      }
    }
    this.#pending = null;
    this.#cancels.clear();
  }
}

const RESPONSE_KEYS_OK = new Set(['v', 'id', 'ok', 'result', 'warnings']);
const RESPONSE_KEYS_ERR = new Set(['v', 'id', 'ok', 'error', 'warnings']);

export { isUtf8 as _isUtf8ForTests };

/** Returns why msg is not a well-formed response envelope, or null. */
export function checkResponse(msg) {
  if (!isPlainObject(msg)) return 'not an object';
  if (msg.v !== PROTOCOL_VERSION) return 'wrong version';
  if (!Number.isInteger(msg.id) || msg.id < 0 || msg.id > MAX_ID) return 'bad id';
  if (typeof msg.ok !== 'boolean') return 'ok is not a boolean';
  const allowed = msg.ok ? RESPONSE_KEYS_OK : RESPONSE_KEYS_ERR;
  for (const k of Object.keys(msg)) {
    if (!allowed.has(k)) return `unexpected field ${JSON.stringify(k).slice(0, 40)}`;
  }
  if (msg.ok) {
    if (!isPlainObject(msg.result)) return 'result is not an object';
    if ('warnings' in msg.result) return 'result has a warnings field';
  } else {
    const e = msg.error;
    if (!isNote(e)) return 'bad error';
    if (!PROTOCOL_ERROR_CODES.includes(e.code) && !OPERATION_ERROR_CODES.includes(e.code)) {
      return `unknown error code ${JSON.stringify(e.code).slice(0, 40)}`;
    }
  }
  if ('warnings' in msg) {
    if (!Array.isArray(msg.warnings)) return 'warnings is not an array';
    for (const w of msg.warnings) {
      if (!isNote(w)) return 'bad warning';
    }
  }
  return null;
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

// An error or a warning: exactly {code, message}, both strings of a sane length.
function isNote(v) {
  return (
    isPlainObject(v) &&
    Object.keys(v).length === 2 &&
    typeof v.code === 'string' &&
    typeof v.message === 'string' &&
    v.code.length > 0 &&
    v.code.length <= MAX_CODE &&
    v.message.length <= MAX_TEXT
  );
}

// JSON.parse cannot tell duplicate keys or "1.0" from "1"; the sidecar's encoder never writes
// either, and a sidecar that did is already trusted with the keys. Invalid UTF-8 is refused.
const utf8Strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

// Result checks. Each returns why the result is wrong, as a string, or the result to hand to the
// caller. Where the protocol lets a version add result fields, the result handed on holds only the
// fields listed in docs/sidecar-protocol.md, each in its form; the rest are dropped, so a field
// the sidecar adds by mistake never reaches the UI (SR-19). recover, reveal, export and cancel
// accept exactly their listed fields.

const INPUT_KINDS = Object.freeze(['legacy', 'mobile', 'dr', 'bundle']);
const CURVES = Object.freeze(['secp256k1', 'ed25519']);
const MAX_INPUTS = 4096;
const ASCII_RE = /^[\x20-\x7e]{1,256}$/;

function checkHello(r) {
  if (r.version !== PROTOCOL_VERSION) return `hello picked version ${JSON.stringify(r.version)}`;
  if (typeof r.tool !== 'string' || !/^[\x20-\x7e]{0,256}$/.test(r.tool)) return 'bad tool version';
  if (r.maxRequestBytes !== MAX_REQUEST_BYTES || r.maxResponseBytes !== MAX_RESPONSE_BYTES) return 'hello names other frame limits';
  return pick(r, ['version', 'tool', 'maxRequestBytes', 'maxResponseBytes']);
}

// set_mnemonic and reset return nothing.
function checkEmpty() {
  return {};
}

function checkAddInputs(r) {
  if (!Array.isArray(r.inputs) || r.inputs.length > MAX_INPUTS) return 'bad inputs';
  const ids = new Set();
  const inputs = [];
  for (const i of r.inputs) {
    if (!isPlainObject(i) || !matches(i.id, ID_RE) || ids.has(i.id)) return 'bad input id';
    if (!isText(i.name) || ('source' in i && !isText(i.source))) return 'bad input name';
    if (!INPUT_KINDS.includes(i.kind)) return 'bad input kind';
    if (typeof i.needsMnemonic !== 'boolean') return 'bad needsMnemonic';
    ids.add(i.id);
    inputs.push(pick(i, ['id', 'name', 'source', 'kind', 'needsMnemonic']));
  }
  return { inputs };
}

function checkAddKeyFile(r) {
  if (!matches(r.id, ID_RE)) return 'bad key file id';
  return { id: r.id };
}

function checkVerify(r) {
  if (!Array.isArray(r.vaults) || r.vaults.length > MAX_INPUTS) return 'bad vaults';
  const vaults = [];
  for (const v of r.vaults) {
    if (!isPlainObject(v) || !matches(v.id, ASCII_RE)) return 'bad vault id';
    if (!isText(v.name)) return 'bad vault name';
    // 0: no input carries the threshold (a version 4 mobile backup); recover needs it passed.
    if (!Number.isInteger(v.threshold) || v.threshold < 0 || v.threshold > MAX_THRESHOLD) return 'bad vault threshold';
    if (!Number.isInteger(v.shares) || v.shares < 0 || v.shares > MAX_INPUTS) return 'bad vault shares';
    if (!Array.isArray(v.curves) || !v.curves.every((c) => CURVES.includes(c)) || new Set(v.curves).size !== v.curves.length) {
      return 'bad vault curves';
    }
    vaults.push({ ...pick(v, ['id', 'name', 'threshold', 'shares']), curves: [...v.curves] });
  }
  return { vaults };
}

function checkReveal(r) {
  if (!exactKeys(r, ['secret'])) return 'unexpected fields in reveal';
  // Hex and WIF (base58) are letters and digits only.
  if (typeof r.secret !== 'string' || !/^[0-9A-Za-z]{1,256}$/.test(r.secret)) return 'reveal returned no usable secret';
  return r;
}

// recover must return public data and handles only (SR-19): nothing beyond the listed fields.
// Each field also has the form of what it claims to be, so private key material put in a public
// field by mistake is caught where its form differs (a 32-byte secp256k1 key is not a 33-byte
// compressed public key). An Ed25519 public key and a private scalar are both 32 bytes of hex and
// cannot be told apart here.
const RECOVER_FORMATS = Object.freeze({
  handle: ID_RE,
  ecdsaPublicKey: /^0[23][0-9a-f]{64}$/,
  ethereumAddress: /^0x[0-9a-fA-F]{40}$/,
  eddsaPublicKey: /^[0-9a-f]{64}$/,
  xrplAddress: /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/,
  solanaAddress: /^[1-9A-HJ-NP-Za-km-z]{32,44}$/,
});

function checkRecover(r, requested) {
  if (!exactKeys(r, ['vault', 'threshold', 'ecdsa', 'expiresInSeconds'], ['eddsa'])) return 'unexpected fields in recover';
  if (r.vault !== requested) return 'recover answered for another vault';
  if (!Number.isInteger(r.threshold) || r.threshold < 1 || r.threshold > MAX_THRESHOLD) return 'bad threshold';
  if (!Number.isInteger(r.expiresInSeconds) || r.expiresInSeconds < 0) return 'bad expiresInSeconds';
  const f = RECOVER_FORMATS;
  if (!exactKeys(r.ecdsa, ['handle', 'publicKey', 'ethereumAddress'])) return 'bad ecdsa key';
  if (!matches(r.ecdsa.handle, f.handle) || !matches(r.ecdsa.publicKey, f.ecdsaPublicKey) || !matches(r.ecdsa.ethereumAddress, f.ethereumAddress)) {
    return 'bad ecdsa key';
  }
  if ('eddsa' in r) {
    const e = r.eddsa;
    if (!exactKeys(e, ['handle', 'publicKey'], ['xrplAddress', 'solanaAddress'])) return 'bad eddsa key';
    if (e.handle === r.ecdsa.handle) return 'both keys behind one handle';
    if (!matches(e.handle, f.handle) || !matches(e.publicKey, f.eddsaPublicKey)) return 'bad eddsa key';
    if ('xrplAddress' in e && !matches(e.xrplAddress, f.xrplAddress)) return 'bad xrpl address';
    if ('solanaAddress' in e && !matches(e.solanaAddress, f.solanaAddress)) return 'bad solana address';
  }
  return r;
}

function matches(v, re) {
  return typeof v === 'string' && re.test(v);
}

function checkExport(r, requested) {
  if (!exactKeys(r, ['path']) || r.path !== requested) return 'export result names another path';
  return r;
}

// A file or vault name: a string of at most MAX_TEXT UTF-16 code units, as for error texts.
function isText(v) {
  return typeof v === 'string' && v.length <= MAX_TEXT;
}

// A copy of obj with only the listed keys it has.
function pick(obj, keys) {
  const out = {};
  for (const k of keys) if (Object.hasOwn(obj, k)) out[k] = obj[k];
  return out;
}

// True if obj is a plain object with every key in required and no key outside required+optional.
function exactKeys(obj, required, optional = []) {
  if (!isPlainObject(obj)) return false;
  for (const k of required) if (!(k in obj)) return false;
  for (const k of Object.keys(obj)) if (!required.includes(k) && !optional.includes(k)) return false;
  return true;
}

function checkCancel(r) {
  if (!exactKeys(r, ['cancelled']) || typeof r.cancelled !== 'boolean') return 'cancel returned no cancelled flag';
  return r;
}

// Argument checks, the same limits the sidecar applies (docs/sidecar-protocol.md). The sidecar
// would refuse a request breaking them as a protocol error and stop, so they fail here instead and
// the session goes on.
const MAX_PATHS = 256;
const MAX_PATH_BYTES = 4096;
const MAX_ASCII = 256;
const MAX_THRESHOLD = 1000;
const REVEAL_FORMATS = Object.freeze(['hex', 'wif_mainnet', 'wif_testnet']);

function checkId(v, name) {
  if (typeof v !== 'string' || !ID_RE.test(v)) throw new TypeError(`${name} must be 32 lowercase hex characters`);
}

function checkPath(v, name) {
  if (typeof v !== 'string' || v.length === 0 || Buffer.byteLength(v, 'utf8') > MAX_PATH_BYTES) {
    throw new RangeError(`${name} must be a string of 1 to ${MAX_PATH_BYTES} bytes`);
  }
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f-\u009f]/.test(v)) throw new RangeError(`${name} contains a control character`);
  if (!v.isWellFormed()) throw new RangeError(`${name} is not valid Unicode`);
}

function checkAscii(v, name) {
  if (typeof v !== 'string' || !/^[\x20-\x7e]+$/.test(v) || v.length > MAX_ASCII) {
    throw new RangeError(`${name} must be 1 to ${MAX_ASCII} printable ASCII characters`);
  }
}

// Marks a promise as handled, for one a Cancel button may not await, and returns it. Callers that
// await it still see the rejection.
function handled(p) {
  p.catch(() => {});
  return p;
}

// Runs a method's checks and request, turning a thrown check into a rejected promise, so every
// method reports problems the same way.
function guard(fn) {
  try {
    return fn();
  } catch (err) {
    return Promise.reject(err);
  }
}

// Checks a secret before anything is sent, so a bad one fails here and the session goes on: the
// sidecar would refuse it as a protocol error and stop.
function checkSecret(bytes, name) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError(`${name} must be passed as a Uint8Array`);
  if (bytes.byteLength < 1 || bytes.byteLength > MAX_SECRET_BYTES) {
    throw new RangeError(`${name} must be 1 to ${MAX_SECRET_BYTES} bytes`);
  }
  if (!isUtf8(bytes)) throw new RangeError(`${name} is not valid UTF-8`);
}

// Checks UTF-8 on the bytes themselves; decoding to a string would leave a copy of the secret
// that cannot be overwritten. Refuses overlong forms, surrogates and code points over U+10FFFF,
// as Go's utf8.Valid does.
function isUtf8(b) {
  for (let i = 0; i < b.length; ) {
    const c = b[i];
    if (c < 0x80) {
      i++;
      continue;
    }
    let n;
    let lo = 0x80;
    let hi = 0xbf;
    if (c >= 0xc2 && c <= 0xdf) n = 1;
    else if (c >= 0xe0 && c <= 0xef) {
      n = 2;
      if (c === 0xe0) lo = 0xa0;
      if (c === 0xed) hi = 0x9f;
    } else if (c >= 0xf0 && c <= 0xf4) {
      n = 3;
      if (c === 0xf0) lo = 0x90;
      if (c === 0xf4) hi = 0x8f;
    } else return false;
    if (b[i + 1] === undefined || b[i + 1] < lo || b[i + 1] > hi) return false;
    for (let k = 2; k <= n; k++) {
      if (b[i + k] === undefined || b[i + k] < 0x80 || b[i + k] > 0xbf) return false;
    }
    i += n + 1;
  }
  return true;
}

// Encodes a secret as base64 for the request and overwrites the caller's bytes. The base64 string
// itself is a JavaScript string that cannot be overwritten (risk R1 in the threat model).
function takeSecret(bytes) {
  const b64 = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
  bytes.fill(0);
  return b64;
}
