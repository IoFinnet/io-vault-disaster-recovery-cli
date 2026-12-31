// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
	"time"
)

// exitOnSignal ends the process with signal num, once the cleanup is done: it puts back the
// signal's default action and sends the signal to itself, so a shell or a supervisor sees what
// really ended the run (a script stops on Ctrl-C, systemd sees a SIGTERM). Should the signal not
// end the process, it exits with 128 plus the number.
func exitOnSignal(num int) {
	sig := syscall.Signal(num)
	signal.Reset(sig)
	_ = syscall.Kill(os.Getpid(), sig)
	time.Sleep(time.Second)
	os.Exit(128 + num)
}
