// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package netjail cuts a desktop app off from the network with an OS mechanism and checks that the
// cut is in force before any secret is accepted. BONY-3613 spike, shared by the Wails and Fyne
// prototypes.
//
//   - Linux: Enter re-executes the binary in a new user and network namespace.
//   - macOS: the App Sandbox without network entitlements, applied by the kernel at exec.
//   - Windows: Windows Firewall outbound block rules installed by an elevated step.
//
// Callers run Enter first, then Verify, and refuse to start when Verify fails.
package netjail
