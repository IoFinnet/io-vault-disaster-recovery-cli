// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The page's decisions that do not touch the DOM, as globalThis.drLogic, so test/renderer.test.js
// can run them under node. A classic script: the page is loaded from file://, where modules are
// refused.

'use strict';

(function (root) {
  // Requests after which the sidecar has dropped the recovered keys and their handles
  // (docs/sidecar-protocol.md, "Session and order", rule 4). The page clears a shown result, a
  // revealed key included, before it sends one, so nothing stays on screen that the sidecar has
  // forgotten, also when the request fails.
  const INVALIDATING = Object.freeze(['pickInputs', 'setMnemonic', 'pickKeyFile', 'verify', 'recover', 'reset']);

  function invalidatesResult(op) {
    return INVALIDATING.includes(op);
  }

  // The recover arguments for a vault row. The threshold is sent only when the user typed one: the
  // value verify showed is what the sidecar uses anyway, and sending it as an override would stop
  // the sidecar from falling back to an older reshare that has the shares. A vault whose backups
  // carry no threshold shows an empty field; the sidecar then answers threshold_required.
  function recoverArgs(vaultId, field) {
    const args = { vault: vaultId };
    if (field && field.edited) {
      const t = Number(field.value);
      if (Number.isInteger(t) && t >= 1 && t <= 1000) args.threshold = t;
    }
    return args;
  }

  root.drLogic = Object.freeze({ INVALIDATING, invalidatesResult, recoverArgs });
})(globalThis);
