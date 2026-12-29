// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build windows

package fileutils

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// The export's DACL is protected (nothing inherited from the folder) and grants access to the
// current user only.
func TestWriteToNewFileWindowsACL(t *testing.T) {
	p := filepath.Join(t.TempDir(), "wallet.json")
	require.NoError(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW))

	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	requireProtected(t, sd)
	requireOnlyUserACE(t, sd, 0)
}

// While it is being written, the temporary file is already owner-only and cannot be opened by
// another handle.
func TestWriteToNewFileWindowsPartialIsPrivateAndUnshared(t *testing.T) {
	dir := t.TempDir()
	var sd *windows.SECURITY_DESCRIPTOR
	var openErr error
	writeHook = func(f *os.File) error {
		var err error
		if sd, err = windows.GetNamedSecurityInfo(f.Name(), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION); err != nil {
			return err
		}
		_, openErr = os.Open(f.Name())
		return nil
	}
	t.Cleanup(func() { writeHook = nil })
	require.NoError(t, WriteToNewFile(filepath.Join(dir, "wallet.json"), []byte("key material"), PermissionOwnerRW))
	requireProtected(t, sd)
	requireOnlyUserACE(t, sd, 0)
	require.Error(t, openErr, "another handle could open the file being written")
}

// fileAllAccess is FA in SDDL (FILE_ALL_ACCESS).
const fileAllAccess = 0x1f01ff

// requireOnlyUserACE checks that the DACL holds exactly one entry, allowing the current user full
// access, with the given ACE flags. It compares SIDs, not SDDL text: SDDL prints well-known
// accounts as aliases (LA for the built-in Administrator, which CI runs as).
func requireOnlyUserACE(t *testing.T, sd *windows.SECURITY_DESCRIPTOR, flags uint8) {
	t.Helper()
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.EqualValues(t, 1, dacl.AceCount, "DACL: %s", sd)
	var ace *windows.ACCESS_ALLOWED_ACE
	require.NoError(t, windows.GetAce(dacl, 0, &ace))
	require.EqualValues(t, windows.ACCESS_ALLOWED_ACE_TYPE, ace.Header.AceType, "DACL: %s", sd)
	require.EqualValues(t, flags, ace.Header.AceFlags, "DACL: %s", sd)
	require.EqualValues(t, fileAllAccess, ace.Mask, "DACL: %s", sd)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	require.True(t, sid.Equals(user.User.Sid), "the entry is for %s, not the current user %s", sid, user.User.Sid)
}

func requireProtected(t *testing.T, sd *windows.SECURITY_DESCRIPTOR) {
	t.Helper()
	control, _, err := sd.Control()
	require.NoError(t, err)
	require.NotZero(t, control&windows.SE_DACL_PROTECTED, "the DACL inherits from the folder: %s", sd)
}
