// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Turns a copy of the app into a release build: writes main/build.js with DEVELOPMENT_BUILD set to
// false, then reads it back. The packaging step (BONY-4402) runs this on the copy it seals, never on
// the source tree. Usage: node scripts/release-build.mjs <app directory>

import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const appDir = process.argv[2];
if (!appDir) {
  console.error('usage: node scripts/release-build.mjs <app directory>');
  process.exit(2);
}
const file = join(resolve(appDir), 'main', 'build.js');
const source = readFileSync(file, 'utf8');
const released = source.replace(/^export const DEVELOPMENT_BUILD = true;$/m, 'export const DEVELOPMENT_BUILD = false;');
if (released === source) {
  console.error(`${file}: no "export const DEVELOPMENT_BUILD = true;" line to change`);
  process.exit(1);
}
writeFileSync(file, released);

const { DEVELOPMENT_BUILD } = await import(pathToFileURL(file).href + `?t=${Date.now()}`);
if (DEVELOPMENT_BUILD !== false) {
  console.error(`${file}: DEVELOPMENT_BUILD is still ${DEVELOPMENT_BUILD}`);
  process.exit(1);
}
console.log(`${file}: release build`);
