// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"os"
	"os/signal"
	"syscall"
)

// forwardSignals passes SIGINT, SIGTERM and SIGHUP on to the app instead of ending the launcher.
// Ctrl+C in a terminal reaches the app twice that way (from the terminal and from here); its quit
// path runs once either way.
func forwardSignals(app *os.Process) {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for sig := range ch {
			_ = app.Signal(sig)
		}
	}()
}
