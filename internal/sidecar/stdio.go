// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package sidecar

import (
	"os"
	"os/signal"
	"syscall"
)

// TakeStdout prepares a sidecar binary's standard streams and returns the file responses go to.
// Call it first thing in main.
//
//   - It returns the real stdout and points os.Stdout at stderr, so text printed with fmt.Print*
//     anywhere in the recovery code cannot get between frames.
//     It swaps the Go variable only: code that kept os.Stdout from before, cgo, or a child process
//     would still reach fd 1. The recovery code has none of these.
//   - It ignores SIGPIPE. Otherwise a write to stdout after the main process has gone would kill
//     the process on the spot, without clearing anything; with it ignored, the write fails and the
//     session shuts down as designed.
func TakeStdout() *os.File {
	signal.Ignore(syscall.SIGPIPE)
	out := os.Stdout
	os.Stdout = os.Stderr
	return out
}
