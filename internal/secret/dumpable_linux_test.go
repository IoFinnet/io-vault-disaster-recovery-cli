// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build linux

package secret

import (
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDisableCoreDumps_NonDumpable(t *testing.T) {
	if !inChild(t) {
		return
	}
	require.NoError(t, DisableCoreDumps())

	dumpable, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_GET_DUMPABLE, 0, 0)
	require.Zero(t, errno)
	require.Zero(t, dumpable, "process is still dumpable")
}
