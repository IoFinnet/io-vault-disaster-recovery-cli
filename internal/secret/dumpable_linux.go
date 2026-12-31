// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build linux

package secret

import "syscall"

// setNonDumpable clears the process "dumpable" flag (prctl PR_SET_DUMPABLE). Besides covering a
// core pattern that pipes dumps to a helper, which RLIMIT_CORE does not stop, it makes
// /proc/<pid>/mem and ptrace attach unavailable to other processes of the same user that lack
// CAP_SYS_PTRACE.
func setNonDumpable() error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0); errno != 0 {
		return errno
	}
	return nil
}
