// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Command fakesidecar runs a sidecar session on stdin and stdout with the stand-in backend from
// package sidecartest. It exists for the Electron-side relay's integration tests
// (desktop/sidecar) and is never shipped.
package main

import (
	"flag"
	"os"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/sidecartest"
)

func main() {
	handleTTL := flag.Duration("handle-ttl", 0, "handle lifetime (0: the default)")
	idle := flag.Duration("idle", 0, "idle timeout (0: the default)")
	body := flag.Duration("body-timeout", 0, "frame body timeout (0: the default)")
	flag.Parse()

	out := sidecar.TakeStdout()

	os.Exit(sidecar.Run(sidecar.Config{
		In:          os.Stdin,
		Out:         out,
		Log:         os.Stderr,
		Backend:     sidecartest.New(),
		Tool:        "fake",
		HandleTTL:   *handleTTL,
		IdleTimeout: *idle,
		BodyTimeout: *body,
	}))
}
