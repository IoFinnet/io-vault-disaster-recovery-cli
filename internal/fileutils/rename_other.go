// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !windows && !linux && !darwin

package fileutils

// renameNoReplace is not available here; publishNoReplace falls back to a hard link.
func renameNoReplace(string, string) error { return errNoRenameNoReplace }
