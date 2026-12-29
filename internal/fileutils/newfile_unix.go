// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !windows

package fileutils

import (
	"errors"
	"os"
	"syscall"
)

// openOwnerOnly creates path exclusively, without following a link at path, owner-only whatever
// the umask.
func openOwnerOnly(path string, perm os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	return f, nil
}

// publishNoReplace gives the file at tmp the name final without replacing anything at final:
// a no-replace rename where the system has one, else a hard link. It returns errNoAtomicPublish
// when the filesystem supports neither.
func publishNoReplace(tmp, final string) error {
	err := renameFn(tmp, final)
	// EPERM: a sandbox (seccomp, container profile) may block renameat2 while link still works.
	if err == nil || !(unsupported(err) || errors.Is(err, syscall.EPERM)) {
		return err
	}
	if err := linkFn(tmp, final); err != nil {
		if unsupported(err) || errors.Is(err, syscall.EPERM) {
			// FAT and exFAT refuse hard links with EPERM.
			return errNoAtomicPublish
		}
		// On NFS a retried link request can report EEXIST although it worked: if final is the
		// file we wrote, it was published.
		if errors.Is(err, syscall.EEXIST) && sameFile(tmp, final) {
			return nil
		}
		return err
	}
	// The caller removes the temporary name, now a second link to the published file.
	return nil
}

// needProbe: Unix filesystems differ in what they support, so WriteToNewFile probes first.
const needProbe = true

func sameFile(a, b string) bool {
	fa, errA := os.Lstat(a)
	fb, errB := os.Lstat(b)
	return errA == nil && errB == nil && os.SameFile(fa, fb)
}

// renameFn and linkFn are the system calls publishNoReplace uses; tests replace them.
var (
	renameFn = renameNoReplace
	linkFn   = os.Link
)

// unsupported reports whether err means the operation is not available here.
func unsupported(err error) bool {
	return errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, errNoRenameNoReplace)
}

// errNoRenameNoReplace is returned by renameNoReplace on systems without one.
var errNoRenameNoReplace = errors.New("no no-replace rename")

// syncDir flushes the directory entry for the new file. Best effort: some filesystems refuse it.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
