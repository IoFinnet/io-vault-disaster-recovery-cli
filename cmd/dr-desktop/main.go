// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Command dr-desktop is a BONY-3613 spike: the PR #76 UI in its own window, served in-process by
// Wails with no TCP listener, running inside an OS-enforced network jail. Not for release.
package main

import (
	"context"
	"log"
	"net/http"
	"os"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/web"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

func main() {
	// Spike only: run without the jail to compare behaviour. Must not exist in a release build.
	if os.Getenv("DR_SPIKE_BASELINE") == "1" {
		log.Print("SPIKE BASELINE: running WITHOUT network isolation")
	} else {
		// Re-launches this binary inside the jail and exits with its status; returns only inside it.
		enterNetworkJail()

		// Fail closed: no window, so no way to type a secret, unless the network is provably gone.
		if err := verifyNoNetwork(); err != nil {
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

	// Spike only: DR_SPIKE_NO_CSP drops the page's CSP so a failed external fetch from the webview
	// proves the OS blocked it, not the CSP.
	handler := srv.DesktopHandler()
	if os.Getenv("DR_SPIKE_NO_CSP") == "1" {
		log.Print("SPIKE: CSP disabled for the OS-level webview egress test")
		handler = srv.Routes()
	}

	var appCtx context.Context
	err = wails.Run(&options.App{
		Title:  "io.finnet Key Recovery Tool",
		Width:  1280,
		Height: 860,
		AssetServer: &assetserver.Options{
			Handler: selftestReport(&appCtx, logRequests(handler)),
		},
		Bind:       []interface{}{&Bridge{api: srv.DesktopHandler()}},
		OnStartup:  func(ctx context.Context) { appCtx = ctx },
		OnDomReady: selftestOnDomReady,
	})
	if err != nil {
		log.Fatalf("wails: %v", err)
	}
}

// logRequests records what the webview asks the in-process server for (spike evidence only).
func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("webview request: %s %s://%s%s", r.Method, r.URL.Scheme, r.Host, r.URL.Path)
		next.ServeHTTP(w, r)
	})
}
