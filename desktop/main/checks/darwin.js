// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The macOS isolation check of the main process: the App Sandbox with no network entitlement
// (desktop/macos/entitlements.plist) refuses a connection to the loopback address with EPERM
// before any packet leaves. Outside the sandbox it fails with ECONNREFUSED, or connects. The
// sidecar makes the same check (internal/netjail).

import { probe } from './probe.js';

/**
 * @param {{probe?: (host: string) => Promise<string>}} [deps] for tests
 * @returns {Promise<{isolated: boolean, reason?: string}>}
 */
export async function checkDarwin(deps = {}) {
  for (const host of ['127.0.0.1', '::1']) {
    const code = await (deps.probe ?? probe)(host);
    if (code !== 'EPERM') {
      return { isolated: false, reason: `a connection to ${host} was not refused by the sandbox (${code})` };
    }
  }
  return { isolated: true };
}
