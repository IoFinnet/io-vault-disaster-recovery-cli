// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !linux && !darwin && !windows

package netjail

import (
	"fmt"
	"runtime"
)

// Verify fails: there is no isolation on this system yet.
func Verify() error {
	return fmt.Errorf("%w: no network isolation on %s yet", ErrNotIsolated, runtime.GOOS)
}
