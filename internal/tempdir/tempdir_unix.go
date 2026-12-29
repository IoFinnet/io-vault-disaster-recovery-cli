// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !windows

package tempdir

import (
	"errors"
	"os"
	"syscall"
)

// restrictDir makes sure no group or other bit survives a permissive umask.
func restrictDir(dir string) error { return os.Chmod(dir, 0o700) }

// processRunning reports whether a process with this id exists. A process owned by another user
// (EPERM) counts as running, so its directory is kept.
func processRunning(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func ownedByMe(path string) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid() && info.IsDir()
}
