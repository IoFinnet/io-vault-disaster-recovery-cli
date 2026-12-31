// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build windows

package main

import "os"

// exitOnSignal ends the process after a console event, once the cleanup is done. Windows has no
// signals to send to itself: exit with 128 plus the number, as a Unix shell would report.
func exitOnSignal(num int) {
	os.Exit(128 + num)
}
