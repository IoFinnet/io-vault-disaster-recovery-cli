// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Command dr-desktop is a BONY-3613 spike: the PR #76 UI in its own window, served in-process by
// Wails with no TCP listener, running inside an OS-enforced network jail. Not for release.
//
// The test switches (no isolation, no CSP, selftest) exist only in builds with the "spike" tag.
package main

import (
	"context"
	"log"
	"os"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/netjail"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/web"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

func main() {
	if !spikeSkipIsolation() {
		// Re-launches this binary inside the jail and exits with its status; returns only inside it.
		netjail.Enter()

		// Fail closed: no window, so no way to type a secret, unless the network is provably gone.
		if err := netjail.Verify(); err != nil {
			log.Printf("network isolation check failed, refusing to start: %v", err)
			os.Exit(3)
		}
		log.Print("network isolation verified")
	}

	srv, err := web.NewServer(web.ServerConfig{})
	if err != nil {
		log.Fatalf("server setup: %v", err)
	}
	defer srv.Stop()

	var appCtx context.Context
	err = wails.Run(&options.App{
		Title:  "io.finnet Key Recovery Tool",
		Width:  1280,
		Height: 860,
		AssetServer: &assetserver.Options{
			Handler: spikeAssetHandler(srv, &appCtx),
		},
		Bind:       []interface{}{&Bridge{api: srv.DesktopHandler()}},
		OnStartup:  func(ctx context.Context) { appCtx = ctx },
		OnDomReady: spikeOnDomReady,
	})
	if err != nil {
		log.Fatalf("wails: %v", err)
	}
}
