// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The Linux isolation check of the main process: the same two facts the sidecar checks with
// internal/netjail.Verify, seen from this process. cmd/dr-launch starts the app in a network
// namespace with only an unconfigured loopback, under a seccomp filter that refuses IP sockets.
//
// Nothing leaves the machine: the probe is a connection to the loopback address, which the
// filter must refuse before a socket exists. Outside the jail it is refused by nobody listening
// (ECONNREFUSED); in a namespace without the filter the network is unreachable (ENETUNREACH).

import { networkInterfaces } from 'node:os';

import { probe } from './probe.js';

/** What the filter makes socket(2) return (netjail.FilterErrno). */
const FILTER_ERRORS = new Set(['EACCES']);

/**
 * @param {{interfaces?: () => object, probe?: (host: string) => Promise<string>}} [deps] for tests
 * @returns {Promise<{isolated: boolean, reason?: string}>}
 */
export async function checkLinux(deps = {}) {
  const interfaces = (deps.interfaces ?? networkInterfaces)();
  for (const [name, addrs] of Object.entries(interfaces)) {
    if ((addrs ?? []).some((a) => !a.internal)) {
      return { isolated: false, reason: `network interface ${name} is present` };
    }
  }
  for (const host of ['127.0.0.1', '::1']) {
    const code = await (deps.probe ?? probe)(host);
    if (!FILTER_ERRORS.has(code)) {
      return { isolated: false, reason: `a connection to ${host} was not refused by the filter (${code})` };
    }
  }
  return { isolated: true };
}
