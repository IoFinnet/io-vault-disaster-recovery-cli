// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { checkDarwin } from './darwin.js';

describe('checkDarwin', () => {
  it('passes only when the sandbox refuses the probe', async () => {
    assert.deepEqual(await checkDarwin({ probe: async () => 'EPERM' }), { isolated: true });
    for (const code of ['ECONNREFUSED', 'connected', 'EACCES', 'error']) {
      const r = await checkDarwin({ probe: async () => code });
      assert.equal(r.isolated, false, code);
    }
  });
});
