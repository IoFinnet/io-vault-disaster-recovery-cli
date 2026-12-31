// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build unix

package sidecar

import (
	"os"

	"golang.org/x/sys/unix"
)

// moveStdout duplicates fd 1 to a new descriptor, closed on exec so no child inherits it, and
// makes fd 1 a copy of stderr. It returns the new descriptor as a file.
func moveStdout() (*os.File, error) {
	fd, err := unix.FcntlInt(1, unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	if err := unix.Dup2(2, 1); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "/dev/stdout"), nil
}
