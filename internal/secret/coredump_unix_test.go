// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build unix

package secret

import (
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// inChildEnv marks a test binary started by inChild.
const inChildEnv = "SECRET_TEST_IN_CHILD"

// inChild reports whether the calling test runs in a child process. If not, it runs the test
// again in a fresh copy of the test binary and fails if the copy fails. DisableCoreDumps cannot be
// undone (the hard limit only goes down, and a non-dumpable process cannot be debugged), so tests
// that call it do so in a child and leave the shared test process alone.
func inChild(t *testing.T) bool {
	t.Helper()
	if os.Getenv(inChildEnv) == "1" {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), inChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "child test failed:\n%s", out)
	require.Contains(t, string(out), "PASS")
	require.NotContains(t, string(out), "no tests to run")
	return false
}

func TestDisableCoreDumps(t *testing.T) {
	if !inChild(t) {
		return
	}
	require.NoError(t, DisableCoreDumps())

	var lim syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_CORE, &lim))
	require.Zero(t, lim.Cur, "soft core limit")
	require.Zero(t, lim.Max, "hard core limit")

	// The hard limit is now zero, so the process cannot raise it again (root can, so the check is
	// skipped there).
	if os.Geteuid() != 0 {
		require.Error(t, syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 1 << 20, Max: 1 << 20}))
	}

	// Calling it twice is fine.
	require.NoError(t, DisableCoreDumps())
}
