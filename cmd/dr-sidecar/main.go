// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Command dr-sidecar is the recovery engine of the desktop app. The Electron main process starts
// it and talks to it over stdin and stdout only (docs/sidecar-protocol.md). It first checks that it
// runs with no network (internal/netjail) and exits with code 3 if not. It takes no flags, and
// from the environment it reads only its temporary directory (TMPDIR, or TMP and TEMP on Windows),
// which the main process sets: everything else comes through the protocol.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/recovery"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/tempdir"
)

// version is the recovery tool's version, set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	out := sidecar.TakeStdout()
	checkIsolation()

	// The main process ends the session by closing stdin. Ctrl+C in the terminal that started the
	// app reaches the sidecar too; the main process handles it and closes stdin, so it is ignored
	// here. Any other stop signal removes what is on disk before the process goes.
	signal.Ignore(os.Interrupt)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		<-stop
		fileutils.RemovePartials()
		_ = tempdir.Cleanup()
		os.Exit(1)
	}()

	// Extracted ZIPs and bundles go in this run's private temporary directory. A sidecar that was
	// killed left its own; remove those first.
	_, sweepErrs := tempdir.SweepStale()
	for _, err := range sweepErrs {
		fmt.Fprintf(os.Stderr, "could not remove a temporary directory left by an earlier run: %v\n", err)
	}

	code := sidecar.Run(sidecar.Config{
		In:      os.Stdin,
		Out:     out,
		Log:     os.Stderr,
		Backend: recovery.New(),
		Tool:    version,
	})
	if err := tempdir.Cleanup(); err != nil {
		fmt.Fprintf(os.Stderr, "could not remove the temporary directory: %v\n", err)
	}
	os.Exit(code)
}
