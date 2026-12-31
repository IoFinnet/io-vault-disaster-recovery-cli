// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Builds the Go sidecar (cmd/dr-sidecar) into desktop/build, where the unpackaged app looks for it.

import { execFileSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const desktop = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const exe = process.platform === 'win32' ? 'dr-sidecar.exe' : 'dr-sidecar';

execFileSync('go', ['build', '-trimpath', '-o', join(desktop, 'build', exe), './cmd/dr-sidecar'], {
  cwd: resolve(desktop, '..'),
  stdio: 'inherit',
  env: { ...process.env, CGO_ENABLED: '0' },
});
