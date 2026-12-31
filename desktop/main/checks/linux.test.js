// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { checkLinux } from './linux.js';

const LOOPBACK_ONLY = () => ({ lo: [{ address: '127.0.0.1', internal: true }] });
const refused = (code) => async () => code;

describe('checkLinux', () => {
  it('passes in the jail: loopback only, and the filter refuses the probe', async () => {
    assert.deepEqual(await checkLinux({ interfaces: LOOPBACK_ONLY, probe: refused('EACCES') }), { isolated: true });
    assert.deepEqual(await checkLinux({ interfaces: () => ({}), probe: refused('EACCES') }), { isolated: true });
  });

  it('fails with a network interface present', async () => {
    const interfaces = () => ({ ...LOOPBACK_ONLY(), eth0: [{ address: '10.0.0.2', internal: false }] });
    const r = await checkLinux({ interfaces, probe: refused('EACCES') });
    assert.deepEqual(r, { isolated: false, reason: 'network interface eth0 is present' });
  });

  it('fails unless the filter refused the probe', async () => {
    // Outside the jail; a namespace without the filter; something listening; any other error.
    for (const code of ['ECONNREFUSED', 'ENETUNREACH', 'connected', 'EPERM', 'error']) {
      const r = await checkLinux({ interfaces: LOOPBACK_ONLY, probe: refused(code) });
      assert.equal(r.isolated, false, code);
      assert.match(r.reason, new RegExp(`\\(${code}\\)`));
    }
  });

  it('fails on this test machine, which is not in the jail', async () => {
    const r = await checkLinux();
    assert.equal(r.isolated, false);
  });
});
