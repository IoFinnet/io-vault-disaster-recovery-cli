// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { allowUnisolated, checkIsolation, CHECKS, DEV_UNISOLATED_FLAG, EXIT_NOT_ISOLATED } from './isolation.js';

describe('checkIsolation', () => {
  it('fails on a platform with no check, which until BONY-3616 is every platform', async () => {
    assert.deepEqual(Object.keys(CHECKS), []);
    const r = await checkIsolation('linux');
    assert.equal(r.isolated, false);
    assert.match(r.reason, /no network isolation check for linux/);
    assert.equal(EXIT_NOT_ISOLATED, 3);
  });

  it('passes only on an explicit isolated: true', async () => {
    const answers = [undefined, null, {}, { isolated: 'yes' }, { isolated: 1 }, { isolated: false, reason: 'eth0 is up' }];
    for (const answer of answers) {
      const r = await checkIsolation('test', { test: async () => answer });
      assert.equal(r.isolated, false, `answer ${JSON.stringify(answer)}`);
    }
    assert.deepEqual(await checkIsolation('test', { test: async () => ({ isolated: true }) }), { isolated: true });
  });

  it('fails when the check throws', async () => {
    const r = await checkIsolation('test', {
      test: async () => {
        throw new Error('probe crashed');
      },
    });
    assert.deepEqual(r, { isolated: false, reason: 'the isolation check failed: probe crashed' });
  });

  it('fails when the check does not answer in time', async () => {
    const r = await checkIsolation('test', { test: () => new Promise(() => {}) }, 20);
    assert.deepEqual(r, { isolated: false, reason: 'the isolation check failed: no answer within 20 ms' });
  });

  it('ignores inherited properties as checks', async () => {
    const r = await checkIsolation('toString', {});
    assert.equal(r.isolated, false);
  });
});

describe('allowUnisolated', () => {
  it('lets only an unpackaged app with the flag run without isolation', () => {
    const src = '/home/dev/repo/desktop';
    assert.equal(allowUnisolated({ developmentBuild: true, isPackaged: false, appPath: src, argv: ['electron', '.', DEV_UNISOLATED_FLAG] }), true);
    assert.equal(allowUnisolated({ developmentBuild: true, isPackaged: true, appPath: src, argv: ['app', DEV_UNISOLATED_FLAG] }), false);
    assert.equal(allowUnisolated({ developmentBuild: true, isPackaged: false, appPath: src, argv: ['electron', '.'] }), false);
    assert.equal(allowUnisolated({ developmentBuild: true, isPackaged: undefined, appPath: src, argv: [DEV_UNISOLATED_FLAG] }), false);
  });

  it('refuses a release build, wherever it runs from', () => {
    const src = '/home/dev/repo/desktop';
    assert.equal(allowUnisolated({ developmentBuild: false, isPackaged: false, appPath: src, argv: [DEV_UNISOLATED_FLAG] }), false);
    assert.equal(allowUnisolated({ isPackaged: false, appPath: src, argv: [DEV_UNISOLATED_FLAG] }), false);
  });

  it('refuses a shipped app.asar started with a stock Electron', () => {
    for (const appPath of ['/opt/dr/resources/app.asar', 'C:\\Program Files\\DR\\resources\\APP.ASAR', '/x/app.asar/sub']) {
      assert.equal(allowUnisolated({ developmentBuild: true, isPackaged: false, appPath, argv: [DEV_UNISOLATED_FLAG] }), false, appPath);
    }
  });
});
