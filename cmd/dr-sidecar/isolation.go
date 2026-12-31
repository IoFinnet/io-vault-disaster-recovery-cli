// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"fmt"
	"os"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/netjail"
)

// exitNotIsolated is the exit code reserved for a failed isolation check (docs/sidecar-protocol.md).
const exitNotIsolated = 3

// checkIsolation exits with exitNotIsolated, before the protocol starts, unless the sidecar runs
// with no network (internal/netjail). A development build (the devunisolated tag, see
// isolation_dev.go) reports a failure and goes on; a release build is built without the tag.
func checkIsolation() {
	err := netjail.Verify()
	if err == nil {
		return
	}
	if allowUnisolated {
		fmt.Fprintf(os.Stderr, "DEVELOPMENT BUILD, going on without network isolation: %v\n", err)
		return
	}
	fmt.Fprintf(os.Stderr, "%v; exiting\n", err)
	os.Exit(exitNotIsolated)
}
