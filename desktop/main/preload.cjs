// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The page's only way out: one function per sidecar operation, as window.dr. A sandboxed preload
// runs as CommonJS and can require nothing but 'electron'. Channel names match CHANNELS in ipc.js.

'use strict';

const { contextBridge, ipcRenderer } = require('electron');

const invoke = (channel) => (...args) => ipcRenderer.invoke(channel, ...args);

contextBridge.exposeInMainWorld(
  'dr',
  Object.freeze({
    info: invoke('dr:info'),
    pickInputs: invoke('dr:pick-inputs'),
    setMnemonic: invoke('dr:set-mnemonic'),
    pickKeyFile: invoke('dr:pick-key-file'),
    verify: invoke('dr:verify'),
    recover: invoke('dr:recover'),
    reveal: invoke('dr:reveal'),
    exportKeystore: invoke('dr:export-keystore'),
    cancel: invoke('dr:cancel'),
    reset: invoke('dr:reset'),
  }),
);
