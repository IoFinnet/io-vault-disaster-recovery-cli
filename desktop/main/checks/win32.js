// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The Windows isolation check of the main process: cmd/dr-launch starts the app in an AppContainer
// with no network capability, which refuses even a connection to the loopback address (EACCES,
// from WSAEACCES) before any packet leaves. Outside one it fails with ECONNREFUSED, or connects.
// The sidecar makes the same check (internal/netjail).

import { probe } from './probe.js';

/**
 * @param {{probe?: (host: string) => Promise<string>}} [deps] for tests
 * @returns {Promise<{isolated: boolean, reason?: string}>}
 */
export async function checkWin32(deps = {}) {
  for (const host of ['127.0.0.1', '::1']) {
    const code = await (deps.probe ?? probe)(host);
    if (code !== 'EACCES') {
      return { isolated: false, reason: `a connection to ${host} was not refused by the AppContainer (${code})` };
    }
  }
  return { isolated: true };
}
