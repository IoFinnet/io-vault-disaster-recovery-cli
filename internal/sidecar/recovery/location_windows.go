// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recovery

import (
	"path/filepath"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/protocol"
	"golang.org/x/sys/windows"
)

// checkLocal refuses a path on a mapped network drive. The session already refuses UNC and device
// paths (docs/sidecar-protocol.md); a drive letter can still point at a share.
func checkLocal(path string) error {
	vol := filepath.VolumeName(path)
	if vol == "" {
		return protocol.OpError(protocol.CodeBadPath, "%s is not on a local drive", filepath.Base(path))
	}
	root, err := windows.UTF16PtrFromString(vol + `\`)
	if err != nil {
		return protocol.OpError(protocol.CodeBadPath, "%s is not on a local drive", filepath.Base(path))
	}
	switch windows.GetDriveType(root) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_CDROM, windows.DRIVE_RAMDISK:
		return nil
	}
	return protocol.OpError(protocol.CodeBadPath, "%s is on a network drive: copy it to this computer first", filepath.Base(path))
}
