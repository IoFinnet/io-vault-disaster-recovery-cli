// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build windows

package fileutils

import (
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
}
