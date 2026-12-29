// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package fileutils

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

func StripPathFromError(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return &fs.PathError{
			Op:   pathErr.Op,
			Path: filepath.Base(pathErr.Path),
			Err:  pathErr.Err,
		}
	}
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) {
		return &os.LinkError{Op: linkErr.Op, Old: filepath.Base(linkErr.Old), New: filepath.Base(linkErr.New), Err: linkErr.Err}
	}
	return err
}

// PermissionOwnerRW is the file mode granting only the owner read/write access.
const PermissionOwnerRW os.FileMode = 0600

// PermissionOwnerRWX is the directory mode granting only the owner full access.
const PermissionOwnerRWX os.FileMode = 0700
