// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build darwin || freebsd

package recovery

import "golang.org/x/sys/unix"

// isRemote reports whether a resolved path is on a filesystem the system does not mark local
// (NFS, SMB, AFP and other network mounts).
func isRemote(path string) (bool, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return false, err
	}
	return uint64(st.Flags)&unix.MNT_LOCAL == 0, nil
}
