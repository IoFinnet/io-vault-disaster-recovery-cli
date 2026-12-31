// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The checks main.js applies to the page's requests, as plain functions so they run under
// `node --test`: which frame may use the IPC channels, and which URLs the page may load.
//
// File URLs are compared as the paths they name, not as text: Chromium may write the same file
// differently from pathToFileURL (a lower-case drive letter on Windows, percent-encoding of spaces
// or non-ASCII names), and a mismatch would refuse every request from the page.

import { fileURLToPath } from 'node:url';

/**
 * The file path a file URL names, or null for any other URL or one with a query or fragment. On
 * Windows and macOS, whose usual filesystems ignore case, the path is lower-cased.
 */
function filePath(url, platform) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.protocol !== 'file:' || u.search !== '' || u.hash !== '') return null;
  let p;
  try {
    p = fileURLToPath(u, { windows: platform === 'win32' });
  } catch {
    return null;
  }
  return platform === 'win32' || platform === 'darwin' ? p.toLowerCase() : p;
}

/**
 * Whether an IPC request comes from the bundled page in the window's top frame. A subframe, a
 * page navigated elsewhere or another window is refused, even if it loaded the same file.
 *
 * @param {{senderFrame?: {url?: string} | null}} event the ipcMain event
 * @param {object} mainFrame the window's webContents.mainFrame
 * @param {string} pageURL file URL of renderer/index.html
 * @param {string} [platform] process.platform; tests pass another
 */
export function isTrustedSender(event, mainFrame, pageURL, platform = process.platform) {
  const frame = event?.senderFrame;
  if (frame == null || frame !== mainFrame || typeof frame.url !== 'string') return false;
  const got = filePath(frame.url, platform);
  return got !== null && got === filePath(pageURL, platform);
}

/**
 * Whether the page may load url: only files in the renderer directory, and DevTools' own pages
 * in a development run. Everything else is cancelled, remote or local.
 *
 * @param {string} url the request's URL
 * @param {string} rendererDir file URL of the renderer directory, ending in '/'
 * @param {boolean} allowDevTools true only for a development run (see isolation.js)
 * @param {string} [platform] process.platform; tests pass another
 */
export function isAllowedRequest(url, rendererDir, allowDevTools, platform = process.platform) {
  if (typeof url !== 'string') return false;
  if (allowDevTools && url.startsWith('devtools://')) return true;
  const got = filePath(url, platform);
  const dir = filePath(rendererDir, platform);
  if (got === null || dir === null) return false;
  // dir ends in a separator: pathToFileURL of a directory plus '/'. The resolved path cannot
  // climb out of it (fileURLToPath resolves '..').
  return got.startsWith(dir);
}
