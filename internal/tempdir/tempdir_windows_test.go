// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build windows

package tempdir

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// The run's directory has a protected DACL for the current user, files made in it inherit only
// that entry, and SweepStale recognises the directory as the current user's.
func TestRootWindowsACLAndOwner(t *testing.T) {
	useBase(t)
	r, err := Root()
	require.NoError(t, err)

	sd, err := windows.GetNamedSecurityInfo(r, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	requireProtected(t, sd)
	requireOnlyUserACE(t, sd, windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE)

	f := filepath.Join(r, "inner.json")
	require.NoError(t, os.WriteFile(f, []byte("{}"), 0o600))
	fsd, err := windows.GetNamedSecurityInfo(f, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	requireOnlyUserACE(t, fsd, windows.INHERITED_ACE)

	require.True(t, ownedByMe(r), "the run's own directory is not recognised as the user's")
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
