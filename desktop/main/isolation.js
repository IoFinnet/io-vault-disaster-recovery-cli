// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The fail-closed start (ADR 0001, SR-1): the app checks that the operating system blocks its
// network before it opens a window or starts the sidecar, and exits with EXIT_NOT_ISOLATED when it
// cannot confirm it. Plain Node.js, so it runs under `node --test`.
//
// Linux: checks/linux.js, and Windows: checks/win32.js (the app is started by cmd/dr-launch).
// macOS: checks/darwin.js (the App Sandbox, from the app's signature). On any other platform the
// app does not start; only a development run from the source tree started with DEV_UNISOLATED_FLAG
// goes on without isolation.

import { checkDarwin } from './checks/darwin.js';
import { checkLinux } from './checks/linux.js';
import { checkWin32 } from './checks/win32.js';

/** Exit code when network isolation is not confirmed, as in docs/sidecar-protocol.md. */
export const EXIT_NOT_ISOLATED = 3;

/** Lets a development run from the source tree start without isolation. Shipped apps ignore it. */
export const DEV_UNISOLATED_FLAG = '--dev-unisolated';

/** How long a check may take before it counts as failed. */
export const CHECK_TIMEOUT_MS = 30 * 1000;

/**
 * The isolation check for each platform, by `process.platform`. A check resolves with
 * {isolated: true} or {isolated: false, reason}.
 *
 * @type {Readonly<Record<string, () => Promise<{isolated: boolean, reason?: string}>>>}
 */
export const CHECKS = Object.freeze({ darwin: checkDarwin, linux: checkLinux, win32: checkWin32 });

/**
 * Runs the check for `platform`. Anything but an explicit {isolated: true} is a failure: a missing
 * check, a check that throws, or one that answers something else.
 *
 * @returns {Promise<{isolated: true} | {isolated: false, reason: string}>}
 */
export async function checkIsolation(platform = process.platform, checks = CHECKS, timeoutMs = CHECK_TIMEOUT_MS) {
  const check = Object.hasOwn(checks, platform) ? checks[platform] : undefined;
  if (typeof check !== 'function') {
    return { isolated: false, reason: `no network isolation check for ${platform} yet` };
  }
  let result;
  let timer;
  try {
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`no answer within ${timeoutMs} ms`)), timeoutMs);
    });
    result = await Promise.race([check(), timeout]);
  } catch (err) {
    return { isolated: false, reason: `the isolation check failed: ${err?.message ?? err}` };
  } finally {
    clearTimeout(timer);
  }
  if (result?.isolated === true) return { isolated: true };
  return { isolated: false, reason: typeof result?.reason === 'string' ? result.reason : 'the network is not blocked' };
}

/**
 * Whether the app runs from its source tree, for development: a development build (build.js), not
 * packaged, and its code outside any .asar archive. The build flag is what a release turns off
 * (scripts/release-build.mjs); the other two keep a development build that was packaged by
 * mistake from counting. Electron's isPackaged alone would not do: it is false whenever the
 * executable is named electron.
 *
 * @param {{developmentBuild: boolean, isPackaged: boolean, appPath: string}} app
 */
export function isSourceRun({ developmentBuild, isPackaged, appPath }) {
  if (developmentBuild !== true || isPackaged !== false || typeof appPath !== 'string') return false;
  return !appPath.split(/[\\/]/).some((part) => part.toLowerCase().endsWith('.asar'));
}

/**
 * Whether a run may go on without isolation: only a source run (isSourceRun) started with
 * DEV_UNISOLATED_FLAG, for development with test data.
 *
 * @param {{developmentBuild: boolean, isPackaged: boolean, appPath: string, argv: string[]}} app
 */
export function allowUnisolated({ developmentBuild, isPackaged, appPath, argv }) {
  return isSourceRun({ developmentBuild, isPackaged, appPath }) && Array.isArray(argv) && argv.includes(DEV_UNISOLATED_FLAG);
}
