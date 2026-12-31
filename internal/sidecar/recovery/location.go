// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recovery

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/protocol"
)

// remoteFn reports whether a resolved path is on a network filesystem (location_*.go); tests
// replace it.
var remoteFn = isRemote

// checkLocal refuses a path on a network share: a mapped drive or a share on Windows, an NFS,
// SMB/CIFS or other network mount elsewhere. The session already refuses UNC and device paths
// (docs/sidecar-protocol.md), but a local-looking path can still lead to a share, through a
// drive letter or a symbolic link, so the check is made on the path with every link resolved.
// (Go does not resolve a Windows junction, and NTFS does not let one point at a share.) For a
// file that does not exist yet (an export), its folder is checked.
//
// The backend calls it when a file is added and again each time it reads it, since a link can be
// changed in between. A FUSE mount is not refused: it can be a remote one (sshfs) or a local
// drive (exFAT, NTFS), and the two cannot be told apart.
func checkLocal(path string) error {
	name := filepath.Base(path)
	resolved, err := resolve(path)
	if err != nil {
		return protocol.OpError(protocol.CodeBadPath, "%s cannot be read", name)
	}
	remote, err := remoteFn(resolved)
	if err != nil {
		return protocol.OpError(protocol.CodeBadPath, "%s cannot be read", name)
	}
	if remote {
		return protocol.OpError(protocol.CodeBadPath, "%s is on a network drive: copy it to this computer first", name)
	}
	return nil
}

// resolve returns path with every link resolved or, when path does not exist yet, its folder's.
func resolve(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return resolved, err
	}
	return filepath.EvalSymlinks(filepath.Dir(path))
}
