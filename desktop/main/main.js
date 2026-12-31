// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The Electron main process of the desktop recovery app (ADR 0001). It confirms network isolation
// before anything else, starts the Go sidecar, opens one window on the bundled page and relays the
// page's requests to the sidecar. It never handles a recovered key itself: the sidecar keeps them
// behind handles (docs/sidecar-protocol.md).
//
// Not here yet, each with its own ticket: the per-OS isolation checks (BONY-3616), fuses, the
// debug-switch guard and the rest of the lockdown (BONY-3617), the sealed asar build (BONY-3614)
// and packaging (BONY-4402).

import { app, BrowserWindow, dialog, ipcMain, Menu, session } from 'electron';
import { appendFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { DEVELOPMENT_BUILD } from './build.js';
import { Engine } from './engine.js';
import { isAllowedRequest, isTrustedSender } from './guards.js';
import { CHANNELS, handlers, settle } from './ipc.js';
import { allowUnisolated, checkIsolation, EXIT_NOT_ISOLATED, isSourceRun } from './isolation.js';

const here = dirname(fileURLToPath(import.meta.url));
const pagePath = join(here, '..', 'renderer', 'index.html');
const pageURL = pathToFileURL(pagePath).href;
const rendererDir = pathToFileURL(join(here, '..', 'renderer')).href + '/';
// DevTools and the development flag only for a run from the source tree, see isSourceRun.
const sourceRun = isSourceRun({ developmentBuild: DEVELOPMENT_BUILD, isPackaged: app.isPackaged, appPath: app.getAppPath() });

function sidecarPath() {
  const exe = process.platform === 'win32' ? 'dr-sidecar.exe' : 'dr-sidecar';
  return sourceRun ? join(here, '..', 'build', exe) : join(process.resourcesPath, exe);
}

/** Native dialogs for ipc.js. Paths come only from here, never from the page (SR-24). */
function dialogsFor(win) {
  return {
    async open({ title, filters, multi }) {
      const r = await dialog.showOpenDialog(win, {
        title,
        filters,
        properties: multi ? ['openFile', 'multiSelections'] : ['openFile'],
      });
      return r.canceled ? null : r.filePaths;
    },
    async save({ title, filters, defaultName }) {
      const r = await dialog.showSaveDialog(win, { title, filters, defaultPath: defaultName });
      return r.canceled || !r.filePath ? null : r.filePath;
    },
  };
}

/**
 * The page may load its own files and nothing else; it gets no permission. A development run
 * also lets DevTools load its own pages (DevTools are off in a shipped app).
 */
function lockSession() {
  session.defaultSession.webRequest.onBeforeRequest((details, callback) => {
    callback({ cancel: !isAllowedRequest(details.url, rendererDir, sourceRun) });
  });
  session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  session.defaultSession.setPermissionCheckHandler(() => false);
}

function createWindow() {
  const win = new BrowserWindow({
    width: 1200,
    height: 860,
    show: false,
    webPreferences: {
      preload: join(here, 'preload.cjs'),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      webSecurity: true,
      spellcheck: false,
      devTools: sourceRun,
    },
  });
  win.webContents.on('will-navigate', (event) => event.preventDefault());
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.once('ready-to-show', () => win.show());
  win.loadFile(pagePath);
  return win;
}

function registerIPC(engine, win, info) {
  const table = handlers(engine, dialogsFor(win), info);
  for (const channel of Object.values(CHANNELS)) {
    ipcMain.handle(channel, (event, ...args) => {
      // Only the bundled page, in its top frame, may ask.
      if (!isTrustedSender(event, win.webContents.mainFrame, pageURL)) {
        return { ok: false, error: { code: 'bad_request', message: 'Request refused.', warnings: [] } };
      }
      return settle(table[channel], args);
    });
  }
}

/**
 * Exits with EXIT_NOT_ISOLATED, saying why on stderr and in start.log in the app's data folder:
 * an app started from a desktop shortcut, or in a Windows AppContainer, has no console to show
 * stderr. The reason names no secret: none has been entered yet.
 */
function refuseToStart(reason) {
  const line = `${new Date().toISOString()} ${reason}; exiting\n`;
  process.stderr.write(line);
  try {
    appendFileSync(join(app.getPath('userData'), 'start.log'), line, { mode: 0o600 });
  } catch {
    // stderr has it
  }
  app.exit(EXIT_NOT_ISOLATED);
}

async function start() {
  // Fail closed: no window, no sidecar and no secret before isolation is confirmed (SR-1).
  const isolation = await checkIsolation();
  if (!isolation.isolated) {
    if (!allowUnisolated({ developmentBuild: DEVELOPMENT_BUILD, isPackaged: app.isPackaged, appPath: app.getAppPath(), argv: process.argv })) {
      refuseToStart(`network isolation not confirmed: ${isolation.reason}`);
      return;
    }
    process.stderr.write('DEVELOPMENT RUN WITHOUT NETWORK ISOLATION: use test data only\n');
  }

  await app.whenReady();
  if (process.platform === 'darwin') {
    // macOS needs an Edit menu for copy and paste in the window.
    Menu.setApplicationMenu(Menu.buildFromTemplate([{ role: 'appMenu' }, { role: 'editMenu' }]));
  } else {
    Menu.setApplicationMenu(null);
  }
  lockSession();

  // The sidecar gets no environment but its temp directory, which it can write in the sandbox.
  const engine = new Engine(sidecarPath(), { tempDir: app.getPath('temp') });
  // The sidecar checks its own isolation and exits with code 3 without it: start it before any
  // window, so the app refuses to start then too.
  try {
    await engine.sidecar();
  } catch (err) {
    refuseToStart(`the recovery engine did not start (${err?.message ?? err})`);
    return;
  }
  const win = createWindow();
  registerIPC(engine, win, { version: app.getVersion(), isolated: isolation.isolated });

  app.on('window-all-closed', () => app.quit());
  // A signal (logout, shutdown, Ctrl+C in a terminal) quits through will-quit like closing the
  // window, so the sidecar still clears its secrets.
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(signal, () => app.quit());
  }
  let closing = false;
  app.on('will-quit', (event) => {
    event.preventDefault();
    if (closing) return;
    closing = true;
    // The sidecar overwrites its secrets when its stdin closes; wait for it, then exit. A second
    // app.quit() after a prevented will-quit does not quit again, so this ends with app.exit().
    engine.close().finally(() => app.exit(0));
  });
}

app.on('web-contents-created', (_event, contents) => {
  contents.on('will-attach-webview', (event) => event.preventDefault());
});

start().catch((err) => {
  process.stderr.write(`could not start: ${err?.stack ?? err}\n`);
  app.exit(1);
});
