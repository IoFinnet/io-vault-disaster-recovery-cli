// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The probe the isolation checks share: a connection to a loopback address, port 9 (discard).
// Nothing leaves the machine; what matters is which error refuses it.

import { connect } from 'node:net';

/** Resolves with the error code of a connection to host, or 'connected'. */
export function probe(host) {
  return new Promise((resolve) => {
    let socket;
    try {
      socket = connect({ host, port: 9 });
    } catch (err) {
      resolve(err?.code ?? 'error');
      return;
    }
    socket.once('connect', () => {
      socket.destroy();
      resolve('connected');
    });
    socket.once('error', (err) => resolve(err?.code ?? 'error'));
  });
}

