// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Builds the Go sidecar (cmd/dr-sidecar) and, on Linux and Windows, the launcher (cmd/dr-launch) into
// desktop/build, where the app run from the source tree looks for them. The sidecar is a
// development build (the devunisolated tag): it reports a missing isolation and goes on, so the app
// also runs with --dev-unisolated. A release is built without the tag.

import { execFileSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const desktop = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const exe = process.platform === 'win32' ? 'dr-sidecar.exe' : 'dr-sidecar';

const go = (args) =>
  execFileSync('go', args, { cwd: resolve(desktop, '..'), stdio: 'inherit', env: { ...process.env, CGO_ENABLED: '0' } });

go(['build', '-trimpath', '-tags', 'devunisolated', '-o', join(desktop, 'build', exe), './cmd/dr-sidecar']);
if (process.platform === 'linux' || process.platform === 'win32') {
  const launcher = process.platform === 'win32' ? 'dr-launch.exe' : 'dr-launch';
  go(['build', '-trimpath', '-o', join(desktop, 'build', launcher), './cmd/dr-launch']);
}
