// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build windows

package fileutils

import (
	"os"
	"path/filepath"
	"testing"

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
	control, _, err := sd.Control()
	require.NoError(t, err)
	require.NotZero(t, control&windows.SE_DACL_PROTECTED, "the DACL inherits from the folder")

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	sddl := sd.String()
	require.Contains(t, sddl, user.User.Sid.String())
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.EqualValues(t, 1, dacl.AceCount, "DACL: %s", sddl)
	require.Contains(t, sddl, "(A;;FA;;;"+user.User.Sid.String()+")", "one full-access allow entry for the user")
}

// While it is being written, the temporary file is already owner-only and cannot be opened by
// another handle.
func TestWriteToNewFileWindowsPartialIsPrivateAndUnshared(t *testing.T) {
	dir := t.TempDir()
	var sddl string
	var openErr error
	writeHook = func(f *os.File) error {
		sd, err := windows.GetNamedSecurityInfo(f.Name(), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return err
		}
		sddl = sd.String()
		_, openErr = os.Open(f.Name())
		return nil
	}
	t.Cleanup(func() { writeHook = nil })
	require.NoError(t, WriteToNewFile(filepath.Join(dir, "wallet.json"), []byte("key material"), PermissionOwnerRW))
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	require.Contains(t, sddl, "D:P(A;;FA;;;"+user.User.Sid.String()+")")
	require.Error(t, openErr, "another handle could open the file being written")
}
