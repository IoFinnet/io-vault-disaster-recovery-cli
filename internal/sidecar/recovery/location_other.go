// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !linux && !darwin && !freebsd && !windows

package recovery

import "errors"

// isRemote cannot tell on this system, so it fails and checkLocal refuses every path (as "cannot
// be read"): the desktop app is not built here, and a check that cannot be made refuses.
func isRemote(string) (bool, error) {
	return false, errors.New("no network filesystem check on this system")
}
