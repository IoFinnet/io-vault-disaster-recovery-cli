// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !unix

package sidecar

import "os"

// moveStdout returns os.Stdout as it is: outside Unix, TakeStdout swaps the os.Stdout variable only.
func moveStdout() (*os.File, error) {
	return os.Stdout, nil
}
