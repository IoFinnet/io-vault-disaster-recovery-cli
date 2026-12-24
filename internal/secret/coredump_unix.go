// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build unix

package secret

import (
	"errors"
	"fmt"
	"syscall"
)

// DisableCoreDumps sets the core file size limit (RLIMIT_CORE) to zero, soft and hard, so a crash
// does not write the process memory, and any key in it, to a core file. Lowering the hard limit
// means nothing later in the process can raise it again. On Linux the process is also marked
// non-dumpable (see setNonDumpable). Call it once at startup, before any secret is read.
//
// Both steps are always tried; if either fails, the error names each step that failed.
func DisableCoreDumps() error {
	var errs []error
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		errs = append(errs, fmt.Errorf("could not disable core dumps: %w", err))
	}
	if err := setNonDumpable(); err != nil {
		errs = append(errs, fmt.Errorf("could not mark the process non-dumpable: %w", err))
	}
	return errors.Join(errs...)
}
