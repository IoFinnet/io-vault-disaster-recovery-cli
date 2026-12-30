// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package fileutils

import (
	"os"

	"golang.org/x/sys/unix"
)

// renameNoReplace renames tmp to final, failing with EEXIST if final exists (renamex_np with
// RENAME_EXCL).
func renameNoReplace(tmp, final string) error {
	if err := unix.RenamexNp(tmp, final, unix.RENAME_EXCL); err != nil {
		return &os.LinkError{Op: "rename", Old: tmp, New: final, Err: err}
	}
	return nil
}
