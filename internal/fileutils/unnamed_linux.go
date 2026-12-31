// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package fileutils

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// openUnnamedFn opens an unnamed file for an export; tests set it to nil to take the named path.
var openUnnamedFn = openUnnamed

// openUnnamed creates a file with no name in dir (O_TMPFILE), owner-only. If the process dies
// before linkUnnamed gives it a name, the system discards it: no partial file is left. It fails
// where the filesystem has no unnamed files (FAT, exFAT, NFS, most FUSE drives) or /proc is not
// mounted, which linkUnnamed needs.
func openUnnamed(dir string, perm os.FileMode) (*os.File, error) {
	fd, err := unix.Open(dir, unix.O_TMPFILE|unix.O_WRONLY|unix.O_CLOEXEC, uint32(perm))
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	f := os.NewFile(uintptr(fd), dir)
	if _, err := os.Lstat(procFD(f)); err != nil {
		_ = f.Close()
		return nil, err
	}
	restoreOwnerBits(f, perm)
	return f, nil
}

// linkUnnamed gives the unnamed file f the name final. Like a hard link, it fails if anything,
// even a dangling link, is at final, and follows nothing there.
func linkUnnamed(f *os.File, final string) error {
	if err := unix.Linkat(unix.AT_FDCWD, procFD(f), unix.AT_FDCWD, final, unix.AT_SYMLINK_FOLLOW); err != nil {
		return &os.LinkError{Op: "link", Old: f.Name(), New: final, Err: err}
	}
	return nil
}

func procFD(f *os.File) string {
	return "/proc/self/fd/" + strconv.Itoa(int(f.Fd()))
}

// writeUnnamed writes data to an unnamed file in dir, then names it filename, so a process killed
// halfway leaves no file behind. It reports false where it could not be done this way (no unnamed
// files, or no way to name one, on this filesystem) and nothing it wrote remains: the caller then
// takes the named path.
func writeUnnamed(dir, filename string, data []byte, perm os.FileMode) (bool, error) {
	f, err := openUnnamedTracked(dir, perm)
	if errors.Is(err, ErrStopped) {
		return true, err
	}
	if err != nil {
		return false, nil
	}
	defer f.Close()
	if err := writeAll(f, data); err != nil {
		return true, fmt.Errorf("failed writing %s: %w", filepath.Base(filename), err)
	}
	switch err := linkUnnamedTracked(f, filename); {
	case err == nil:
		syncDir(dir)
		return true, nil
	case errors.Is(err, ErrStopped):
		return true, err
	case errors.Is(err, os.ErrExist):
		return true, fmt.Errorf("%w: %s", ErrExists, filename)
	case unsupported(err) || errors.Is(err, syscall.EPERM):
		// Unnamed files but no way to link them (some FUSE drives): the data, never named, is
		// discarded on close.
		return false, nil
	default:
		return true, fmt.Errorf("failed creating %s: %w", filename, StripPathFromError(err))
	}
}

// openUnnamedTracked opens an unnamed file, or refuses once RemovePartials has run. It holds
// partialsMu as openTracked does.
func openUnnamedTracked(dir string, perm os.FileMode) (*os.File, error) {
	partialsMu.Lock()
	defer partialsMu.Unlock()
	if stopped {
		return nil, ErrStopped
	}
	if openHook != nil {
		openHook()
	}
	return openUnnamedFn(dir, perm)
}

// linkUnnamedTracked names the file unless RemovePartials has run: no export appears after it.
func linkUnnamedTracked(f *os.File, final string) error {
	partialsMu.Lock()
	defer partialsMu.Unlock()
	if stopped {
		return ErrStopped
	}
	return linkUnnamed(f, final)
}
