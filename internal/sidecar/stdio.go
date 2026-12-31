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
//   - On Unix it also moves the stdout descriptor: responses go out on a new descriptor, and fd 1
//     becomes a copy of stderr. So writes that reach fd 1 without the os.Stdout variable go to
//     stderr too: an *os.File some package kept from os.Stdout at init (termenv does, through
//     the UI packages), cgo, and child processes.
//     On Windows only the variable is swapped; a file kept from os.Stdout before this call
//     still writes to the real stdout.
//   - It ignores SIGPIPE. Otherwise a write to stdout after the main process has gone would kill
//     the process on the spot, without clearing anything; with it ignored, the write fails and the
//     session shuts down as designed.
func TakeStdout() *os.File {
	signal.Ignore(syscall.SIGPIPE)
	out := os.Stdout
	if f, err := moveStdout(); err == nil {
		out = f
	} else {
		// Only the variable is swapped then, as on Windows.
		_, _ = os.Stderr.WriteString("sidecar: stdout descriptor not moved: " + err.Error() + "\n")
	}
	os.Stdout = os.Stderr
	return out
}
