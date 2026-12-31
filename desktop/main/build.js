// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Set when the app is built. The source tree is a development build: the packaging step
// (BONY-4402) writes this file again with DEVELOPMENT_BUILD = false before the app is sealed into
// app.asar (BONY-3614), so a shipped app has no development switch to turn on, whatever its path
// or executable name. scripts/release-build.mjs does that rewrite and checks it.

/** True only in the source tree: allows --dev-unisolated and DevTools (see isolation.js). */
export const DEVELOPMENT_BUILD = true;
