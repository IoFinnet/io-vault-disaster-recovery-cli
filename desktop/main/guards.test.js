// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { DEVELOPMENT_BUILD } from './build.js';
import { isAllowedRequest, isTrustedSender } from './guards.js';

const desktop = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PAGE = 'file:///opt/dr/resources/app/renderer/index.html';
const DIR = 'file:///opt/dr/resources/app/renderer/';
// PAGE and DIR are Unix paths, so the tests that use them say the platform is Linux.

describe('isTrustedSender', () => {
  const mainFrame = { url: PAGE };

  it('accepts the bundled page in the top frame', () => {
    assert.equal(isTrustedSender({ senderFrame: mainFrame }, mainFrame, PAGE, 'linux'), true);
  });

  it('refuses a subframe, even one showing the same page', () => {
    assert.equal(isTrustedSender({ senderFrame: { url: PAGE } }, mainFrame, PAGE, 'linux'), false);
  });

  it('refuses the top frame once it shows another URL', () => {
    for (const url of ['file:///opt/dr/resources/app/renderer/other.html', 'file:///tmp/index.html', 'devtools://devtools/bundled/inspector.html', 'https://example.com/']) {
      const frame = { url };
      assert.equal(isTrustedSender({ senderFrame: frame }, frame, PAGE, 'linux'), false, url);
    }
  });

  it('refuses an event without a frame', () => {
    assert.equal(isTrustedSender({ senderFrame: null }, mainFrame, PAGE, 'linux'), false);
    assert.equal(isTrustedSender({}, mainFrame, PAGE, 'linux'), false);
    assert.equal(isTrustedSender(undefined, mainFrame, PAGE, 'linux'), false);
  });
});

describe('isAllowedRequest', () => {
  it('lets the page load its own files only', () => {
    assert.equal(isAllowedRequest(DIR + 'app.js', DIR, false, 'linux'), true);
    assert.equal(isAllowedRequest(DIR + 'app.css', DIR, false, 'linux'), true);
    for (const url of [
      'file:///opt/dr/resources/app/main/main.js',
      DIR + '../main/main.js',
      DIR + '%2e%2e/main/main.js',
      'file:///etc/passwd',
      'https://example.com/x.js',
      'http://127.0.0.1:9222/json',
      'data:text/html,hi',
      'devtools://devtools/bundled/inspector.html',
      undefined,
    ]) {
      assert.equal(isAllowedRequest(url, DIR, false, 'linux'), false, String(url));
    }
  });

  it('lets DevTools load its pages only in a development run', () => {
    assert.equal(isAllowedRequest('devtools://devtools/bundled/inspector.html', DIR, true, 'linux'), true);
    assert.equal(isAllowedRequest('https://example.com/', DIR, true, 'linux'), false);
  });
});

describe('build flag', () => {
  it('is a development build in the source tree', () => {
    assert.equal(DEVELOPMENT_BUILD, true);
  });

  it('is turned off by the release step, on a copy', () => {
    const app = mkdtempSync(join(tmpdir(), 'dr-release-build-'));
    try {
      mkdirSync(join(app, 'main'));
      copyFileSync(join(desktop, 'main', 'build.js'), join(app, 'main', 'build.js'));
      execFileSync(process.execPath, [join(desktop, 'scripts', 'release-build.mjs'), app], { stdio: 'pipe' });
      assert.match(readFileSync(join(app, 'main', 'build.js'), 'utf8'), /^export const DEVELOPMENT_BUILD = false;$/m);
      // Running it twice fails: there is nothing left to turn off, so a mistake shows.
      assert.throws(() => execFileSync(process.execPath, [join(desktop, 'scripts', 'release-build.mjs'), app], { stdio: 'pipe' }));
    } finally {
      rmSync(app, { recursive: true, force: true });
    }
    assert.match(readFileSync(join(desktop, 'main', 'build.js'), 'utf8'), /DEVELOPMENT_BUILD = true;/, 'the source tree is untouched');
  });
});

describe('file URLs written differently', () => {
  it('accepts the page however Chromium writes its path', () => {
    const page = 'file:///C:/Program%20Files/DR/resources/app/renderer/index.html';
    for (const url of [
      'file:///c:/Program%20Files/DR/resources/app/renderer/index.html',
      'file:///C:/Program Files/DR/resources/app/renderer/index.html',
      'file:///C:/program%20files/dr/resources/app/renderer/index.html',
    ]) {
      const frame = { url };
      assert.equal(isTrustedSender({ senderFrame: frame }, frame, page, 'win32'), true, url);
    }
    const cyrillic = 'file:///Users/%D0%B2%D0%BE%D0%B2%D0%B0/DR.app/renderer/index.html';
    const frame = { url: 'file:///Users/вова/DR.app/renderer/index.html' };
    assert.equal(isTrustedSender({ senderFrame: frame }, frame, cyrillic, 'darwin'), true);
  });

  it('still refuses another file, a query or a fragment', () => {
    const page = 'file:///opt/dr/renderer/index.html';
    for (const url of ['file:///opt/dr/renderer/Index.html', page + '?x=1', page + '#x']) {
      const frame = { url };
      assert.equal(isTrustedSender({ senderFrame: frame }, frame, page, 'linux'), false, url);
    }
  });

  it('lets the page load its files written another way, and nothing outside', () => {
    const dir = 'file:///C:/Program%20Files/DR/renderer/';
    assert.equal(isAllowedRequest('file:///c:/Program Files/DR/renderer/app.js', dir, false, 'win32'), true);
    assert.equal(isAllowedRequest('file:///c:/Program Files/DR/main/main.js', dir, false, 'win32'), false);
    assert.equal(isAllowedRequest('file:///C:/Program%20Files/DR/renderer-evil/app.js', dir, false, 'win32'), false);
  });
});
