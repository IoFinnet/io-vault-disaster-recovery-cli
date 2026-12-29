// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build windows

package tempdir

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// The run's directory has a protected DACL for the current user, files made in it inherit only
// that entry, and SweepStale recognises the directory as the current user's.
func TestRootWindowsACLAndOwner(t *testing.T) {
	useBase(t)
	r, err := Root()
	require.NoError(t, err)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)

	sd, err := windows.GetNamedSecurityInfo(r, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	require.Contains(t, sd.String(), "D:P(A;OICI;FA;;;"+user.User.Sid.String()+")")

	f := filepath.Join(r, "inner.json")
	require.NoError(t, os.WriteFile(f, []byte("{}"), 0o600))
	fsd, err := windows.GetNamedSecurityInfo(f, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	dacl, _, err := fsd.DACL()
	require.NoError(t, err)
	require.EqualValues(t, 1, dacl.AceCount, "file DACL: %s", fsd.String())
	require.Contains(t, fsd.String(), user.User.Sid.String())

	require.True(t, ownedByMe(r), "the run's own directory is not recognised as the user's")
}
