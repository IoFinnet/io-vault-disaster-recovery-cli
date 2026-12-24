// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build unix

package main

import (
	"fmt"
	"os"
	"regexp"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// reportCoreLimitEnv makes the CLI subprocess print its core size limit after run() returns.
const reportCoreLimitEnv = "RECOVERY_TOOL_REPORT_CORE_LIMIT"

func init() {
	afterRun = func() {
		if os.Getenv(reportCoreLimitEnv) != "1" {
			return
		}
		var lim syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &lim); err != nil {
			fmt.Printf("RLIMIT_CORE error %v\n", err)
			return
		}
		fmt.Printf("RLIMIT_CORE %d %d\n", lim.Cur, lim.Max)
		fmt.Printf("DUMPABLE %d\n", dumpable())
	}
}

// run() turns off core dumps itself, before doing anything else: the CLI, started without any
// input, exits with a zero core size limit and, on Linux, non-dumpable. It runs as a subprocess
// because the change cannot be undone in the test process.
func TestRun_DisablesCoreDumps(t *testing.T) {
	out, _ := runCLIWithEnv(t, t.TempDir(), []string{reportCoreLimitEnv + "=1"})
	require.Contains(t, out, "RLIMIT_CORE 0 0\n", out)
	m := regexp.MustCompile(`DUMPABLE (-?\d+)`).FindStringSubmatch(out)
	require.NotNil(t, m, out)
	if dumpable() != -1 {
		require.Equal(t, "0", m[1], "process is still dumpable")
	}
}
