// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"os/signal"
	"syscall"
)

// ignoreSignals keeps the launcher alive for Ctrl+C and the like while the app, in the same
// process group, handles them and quits; the launcher then exits with the app's status.
func ignoreSignals() {
	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT, syscall.SIGHUP)
}
