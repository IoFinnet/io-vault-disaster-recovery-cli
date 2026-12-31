// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recovery

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// isRemote reports whether a resolved path is not on a local drive: a share (a UNC path, which a
// link can resolve to) or a drive letter mapped to one.
func isRemote(path string) (bool, error) {
	vol := filepath.VolumeName(path)
	if vol == "" || len(vol) != 2 || vol[1] != ':' {
		return true, nil
	}
	root, err := windows.UTF16PtrFromString(vol + `\`)
	if err != nil {
		return false, err
	}
	switch windows.GetDriveType(root) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_CDROM, windows.DRIVE_RAMDISK:
		return false, nil
	}
	return true, nil
}
