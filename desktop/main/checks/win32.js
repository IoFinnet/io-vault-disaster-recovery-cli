// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The Windows isolation check of the main process: cmd/dr-launch starts the app in an AppContainer
// with no network capability, which refuses a connection at once (EACCES, from WSAEACCES). The
// probe goes to a documentation address (RFC 5737) that is never routed on the internet, so
// outside an AppContainer at most one packet goes nowhere and the check fails on a timeout. A
// loopback probe would not do: Windows answers one to a closed port with a reset even from an
// AppContainer. A firewall rule against the app could refuse it the same way; the sidecar also
// checks that its token is an AppContainer's (internal/netjail), and the app does not start
// without the sidecar.

import { probe } from './probe.js';

/** TEST-NET-1 (RFC 5737). */
export const PROBE_HOST = '192.0.2.1';

/**
 * @param {{probe?: (host: string) => Promise<string>}} [deps] for tests
 * @returns {Promise<{isolated: boolean, reason?: string}>}
 */
export async function checkWin32(deps = {}) {
  const code = await (deps.probe ?? probe)(PROBE_HOST);
  if (code !== 'EACCES') {
    return { isolated: false, reason: `a connection to ${PROBE_HOST} was not refused by the AppContainer (${code})` };
  }
  return { isolated: true };
}
