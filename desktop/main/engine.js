// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The main process's one sidecar session. It sends the page's requests one at a time, as the
// protocol requires, and starts the sidecar on first use.
//
// When the sidecar stops on its own (idle timeout, crash, a protocol error, a timeout), the next
// request fails with SidecarStopped instead of quietly starting an empty session, so the page
// learns that its inputs are gone. The request after that starts a new sidecar.

import { SidecarStopped, startSidecar } from '../sidecar/relay.js';

export class Engine {
  #path;
  #options;
  #start;
  #sidecar = null;
  #starting = null;
  #queue = Promise.resolve();
  #closed = false;
  #runs = 0; // requests queued or running

  /**
   * @param {string} sidecarPath the dr-sidecar executable
   * @param {{tempDir?: string}} [options] passed to start, see startSidecar
   * @param {(path: string, options: object) => import('../sidecar/relay.js').Sidecar} [start]
   */
  constructor(sidecarPath, options = {}, start = startSidecar) {
    this.#path = sidecarPath;
    this.#options = options;
    this.#start = start;
  }

  /**
   * Runs fn with the sidecar once every request before it has settled. fn sends one request.
   *
   * @template T
   * @param {(s: import('../sidecar/relay.js').Sidecar) => Promise<T>} fn
   * @returns {Promise<T>}
   */
  run(fn) {
    this.#runs++;
    const result = this.#queue.then(async () => {
      const sidecar = await this.sidecar();
      try {
        return await fn(sidecar);
      } catch (err) {
        // The page has now been told this sidecar stopped: the next request starts a new one.
        if (err instanceof SidecarStopped && this.#sidecar === sidecar) this.#sidecar = null;
        throw err;
      }
    });
    this.#queue = result.then(
      () => {},
      () => {},
    );
    this.#queue.finally(() => this.#runs--);
    return result;
  }

  /** The running sidecar, started and greeted if there is none. */
  async sidecar() {
    if (this.#closed) throw new SidecarStopped('the app is closing');
    if (this.#sidecar) {
      if (!this.#sidecar.stopped) return this.#sidecar;
      // It stopped without the app asking: report that once, then start afresh next time.
      this.#sidecar = null;
      throw new SidecarStopped('the sidecar stopped');
    }
    this.#starting ??= this.#begin().finally(() => {
      this.#starting = null;
    });
    return this.#starting;
  }

  async #begin() {
    const sidecar = this.#start(this.#path, this.#options);
    try {
      await sidecar.hello();
    } catch (err) {
      sidecar.kill('hello failed');
      throw err;
    }
    if (this.#closed) {
      await sidecar.close();
      throw new SidecarStopped('the app is closing');
    }
    this.#sidecar = sidecar;
    return sidecar;
  }

  /**
   * Asks the sidecar to stop its current request; nothing to do when none runs. It bypasses the
   * queue: cancel is the one request the protocol lets through while another runs.
   */
  async cancel() {
    // A cancel that arrives while the sidecar is still starting applies to the request waiting
    // for it, once that is sent.
    // It waits for that start rather than starting one itself, so it never takes the report of a
    // stopped sidecar meant for the page.
    if (!this.#sidecar && this.#runs > 0 && !this.#closed) {
      await new Promise((resolve) => setImmediate(resolve)); // the queued request asks for the sidecar
      if (this.#starting) await this.#starting.catch(() => {});
      await new Promise((resolve) => setImmediate(resolve)); // and sends itself
    }
    if (!this.#sidecar || this.#sidecar.stopped) return { cancelled: false };
    return this.#sidecar.cancel();
  }

  /** Ends the session for good: the sidecar clears its secrets and exits. */
  async close() {
    this.#closed = true;
    if (this.#starting) await this.#starting.catch(() => {});
    const sidecar = this.#sidecar;
    this.#sidecar = null;
    if (sidecar && !sidecar.stopped) await sidecar.close();
  }
}
