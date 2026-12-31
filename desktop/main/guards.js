// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The checks main.js applies to the page's requests, as plain functions so they run under
// `node --test`: which frame may use the IPC channels, and which URLs the page may load.

/**
 * Whether an IPC request comes from the bundled page in the window's top frame. A subframe, a
 * page navigated elsewhere or another window is refused, even if it loaded the same file.
 *
 * @param {{senderFrame?: {url?: string} | null}} event the ipcMain event
 * @param {object} mainFrame the window's webContents.mainFrame
 * @param {string} pageURL file URL of renderer/index.html
 */
export function isTrustedSender(event, mainFrame, pageURL) {
  const frame = event?.senderFrame;
  return frame != null && frame === mainFrame && frame.url === pageURL;
}

/**
 * Whether the page may load url: only files in the renderer directory, and DevTools' own pages
 * in a development run. Everything else is cancelled, remote or local.
 *
 * @param {string} url the request's URL
 * @param {string} rendererDir file URL of the renderer directory, ending in '/'
 * @param {boolean} allowDevTools true only for a development run (see isolation.js)
 */
export function isAllowedRequest(url, rendererDir, allowDevTools) {
  if (typeof url !== 'string') return false;
  if (url.startsWith(rendererDir)) {
    // A path that climbs out of the directory once resolved, such as renderer/../main/x.js.
    try {
      return new URL(url).href.startsWith(rendererDir);
    } catch {
      return false;
    }
  }
  return allowDevTools && url.startsWith('devtools://');
}
