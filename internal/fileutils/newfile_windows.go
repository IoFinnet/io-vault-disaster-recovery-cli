// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build windows

package fileutils

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// OwnerOnlySecurityAttributes returns security attributes with a protected DACL that grants full
// access to the current user alone. For a directory, inherit makes files created in it get the
// same entry. Unix modes mean nothing on Windows: without this a new file or directory inherits
// its parent's permissions.
func OwnerOnlySecurityAttributes(inherit bool) (*windows.SecurityAttributes, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	flags := ""
	if inherit {
		flags = "OICI"
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;" + flags + ";FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa, nil
}

// openOwnerOnly creates path exclusively (CREATE_NEW), owner-only from the moment it exists.
// No other process can open it for reading or writing while key material is written; deleting
// is shared, so RemovePartials can delete it while this process still has it open.
func openOwnerOnly(path string, _ os.FileMode) (*os.File, error) {
	sa, err := OwnerOnlySecurityAttributes(false)
	if err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(longPath(path))
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE|windows.DELETE, windows.FILE_SHARE_DELETE, sa,
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// publishNoReplace renames tmp to final. MoveFileEx without MOVEFILE_REPLACE_EXISTING fails if
// final exists, so nothing there is replaced.
func publishNoReplace(tmp, final string) error {
	from, err := windows.UTF16PtrFromString(longPath(tmp))
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(longPath(final))
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			return &os.LinkError{Op: "rename", Old: tmp, New: final, Err: os.ErrExist}
		}
		// A directory created at final in the meantime gives ACCESS_DENIED; report what is there.
		if _, statErr := os.Lstat(final); statErr == nil {
			return &os.LinkError{Op: "rename", Old: tmp, New: final, Err: os.ErrExist}
		}
		return &os.LinkError{Op: "rename", Old: tmp, New: final, Err: err}
	}
	return nil
}

func syncDir(string) {}

// needProbe: MoveFileEx works on every Windows filesystem, so there is nothing to probe.
const needProbe = false

// longPath gives an absolute path the \\?\ prefix, as the os package does, so paths longer than
// MAX_PATH work without the system-wide long path setting.
func longPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil || len(abs) < 248 || strings.HasPrefix(abs, `\\?\`) {
		return p
	}
	if strings.HasPrefix(abs, `\\`) {
		return `\\?\UNC\` + abs[2:]
	}
	return `\\?\` + abs
}
