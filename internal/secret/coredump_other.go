// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !unix

package secret

// DisableCoreDumps does nothing outside unix: Windows, and also js/wasm, wasip1 and plan9, for
// which the tool is not released. Windows has no per-process core limit; crash dumps come from
// Windows Error Reporting, which writes a full-memory dump when it is configured to (LocalDumps,
// or a debugger registered for crashes). The README notes this.
func DisableCoreDumps() error { return nil }
