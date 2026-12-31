// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package fileutils

import (
	"os"

	"golang.org/x/sys/unix"
)

// renameNoReplace renames tmp to final, failing with EEXIST if final exists (renameat2 with
// RENAME_NOREPLACE; FAT and exFAT support it).
func renameNoReplace(tmp, final string) error {
	if err := unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, final, unix.RENAME_NOREPLACE); err != nil {
		return &os.LinkError{Op: "rename", Old: tmp, New: final, Err: err}
	}
	return nil
}
