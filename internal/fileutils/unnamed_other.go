// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !linux

package fileutils

import "os"

// openUnnamedFn is nil: only Linux has unnamed files (O_TMPFILE), so exports are written to a
// named temporary file first.
var openUnnamedFn func(dir string, perm os.FileMode) (*os.File, error)

func writeUnnamed(string, string, []byte, os.FileMode) (bool, error) { return false, nil }
