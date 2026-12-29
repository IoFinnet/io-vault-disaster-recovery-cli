// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !windows

package fileutils

import (
	"os"
	"syscall"
)

// openOwnerOnly creates path exclusively, without following a link at path.
func openOwnerOnly(path string, perm os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return nil, err
	}
	// The umask can only remove bits; make sure no group or other bit is set either way.
	if err := f.Chmod(perm); err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	return f, nil
}

// publishNoReplace gives the file at tmp the name final. link fails with EEXIST if final exists,
// whatever it is, so nothing there is replaced; the temporary name is then removed.
func publishNoReplace(tmp, final string) error {
	if err := os.Link(tmp, final); err != nil {
		return err
	}
	return os.Remove(tmp)
}

// syncDir flushes the directory entry for the new file. Best effort: some filesystems refuse it.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
