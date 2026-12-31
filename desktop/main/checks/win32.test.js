// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { checkWin32 } from './win32.js';

describe('checkWin32', () => {
  it('passes only when the AppContainer refuses the probe', async () => {
    assert.deepEqual(await checkWin32({ probe: async () => 'EACCES' }), { isolated: true });
    for (const code of ['ECONNREFUSED', 'connected', 'EPERM', 'ETIMEDOUT']) {
      const r = await checkWin32({ probe: async () => code });
      assert.equal(r.isolated, false, code);
    }
  });
});
