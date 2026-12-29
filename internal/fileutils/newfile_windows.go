// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build windows

package fileutils

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// openOwnerOnly creates path exclusively and gives it a protected DACL that grants full access
// to the current user alone, before any data is written. Unix modes mean nothing on Windows: a
// new file would otherwise inherit its directory's permissions.
func openOwnerOnly(path string, perm os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return nil, err
	}
	if err := RestrictToOwner(windows.Handle(f.Fd())); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("restricting access: %w", err)
	}
	return f, nil
}

// RestrictToOwner replaces the DACL of an open file or directory with one entry, full access for
// the current user, and stops it inheriting entries from its parent.
func RestrictToOwner(h windows.Handle) error {
	tok := windows.GetCurrentProcessToken()
	user, err := tok.GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// publishNoReplace renames tmp to final. MoveFileEx without MOVEFILE_REPLACE_EXISTING fails if
// final exists, so nothing there is replaced.
func publishNoReplace(tmp, final string) error {
	from, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(final)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		if err == windows.ERROR_ALREADY_EXISTS || err == windows.ERROR_FILE_EXISTS {
			return &os.LinkError{Op: "rename", Old: tmp, New: final, Err: os.ErrExist}
		}
		return &os.LinkError{Op: "rename", Old: tmp, New: final, Err: err}
	}
	return nil
}

func syncDir(string) {}
