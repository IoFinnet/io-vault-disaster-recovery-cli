// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build spike

package main

import (
	"context"
	"log"
	"net/http"
	"os"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/web"
)

// spikeSkipIsolation: DR_SPIKE_BASELINE=1 runs without the jail, to compare behaviour.
func spikeSkipIsolation() bool {
	if os.Getenv("DR_SPIKE_BASELINE") == "1" {
		log.Print("SPIKE BASELINE: running WITHOUT network isolation")
		return true
	}
	return false
}

// spikeAssetHandler logs webview requests and serves the selftest report. DR_SPIKE_NO_CSP=1 drops
// the page's CSP so a failed external fetch from the webview proves the OS blocked it, not the CSP.
func spikeAssetHandler(srv *web.Server, appCtx *context.Context) http.Handler {
	handler := srv.DesktopHandler()
	if os.Getenv("DR_SPIKE_NO_CSP") == "1" {
		log.Print("SPIKE: CSP disabled for the OS-level webview egress test")
		handler = srv.Routes()
	}
	return selftestReport(appCtx, logRequests(handler))
}

func spikeOnDomReady(ctx context.Context) { selftestOnDomReady(ctx) }

// logRequests records what the webview asks the in-process server for.
func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("webview request: %s %s://%s%s", r.Method, r.URL.Scheme, r.Host, r.URL.Path)
		next.ServeHTTP(w, r)
	})
}
