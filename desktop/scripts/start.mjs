// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Starts the app from the source tree, as it will run when installed: on Linux and Windows through
// the launcher (cmd/dr-launch) that cuts it off from the network. On macOS the App Sandbox comes
// from the app's signature (scripts/bundle-mac.sh), so a run from the source tree is not isolated. Arguments are passed on to the app,
// such as --dev-unisolated. Run scripts/build-sidecar.mjs first (npm start does).

import { spawn } from 'node:child_process';
import { constants } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import electron from 'electron';

const desktop = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = [desktop, ...process.argv.slice(2)];
const launcher = { linux: 'dr-launch', win32: 'dr-launch.exe' }[process.platform];
const [command, commandArgs] = launcher ? [join(desktop, 'build', launcher), [electron, ...args]] : [electron, args];

const child = spawn(command, commandArgs, { stdio: 'inherit' });
// Signals go on to the app, which quits through its own path; this script waits for it.
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, () => child.kill(signal));
// A child ended by a signal exits as a shell reports it: 128 plus the signal's number.
child.on('exit', (code, signal) => process.exit(code ?? 128 + (constants.signals[signal] ?? 0)));
