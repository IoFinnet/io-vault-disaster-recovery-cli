// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recovery

import "golang.org/x/sys/unix"

// Network filesystems by their statfs type. CIFS and SMB2 are not named in x/sys.
const (
	cifsMagic = 0xFF534D42
	smb2Magic = 0xFE534D42
)

var networkFS = map[uint32]bool{
	unix.NFS_SUPER_MAGIC:  true,
	unix.SMB_SUPER_MAGIC:  true,
	cifsMagic:             true,
	smb2Magic:             true,
	unix.CODA_SUPER_MAGIC: true,
	unix.AFS_SUPER_MAGIC:  true,
	unix.AFS_FS_MAGIC:     true,
	unix.CEPH_SUPER_MAGIC: true,
	unix.V9FS_MAGIC:       true,
}

// isRemote reports whether a resolved path is on a network filesystem.
func isRemote(path string) (bool, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return false, err
	}
	return networkFS[uint32(st.Type)], nil
}
