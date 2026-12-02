// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !spike

package main

import (
	"context"
	"net/http"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/web"
)

// Without the "spike" tag there is no way to skip isolation, drop the CSP or run the selftest.

func spikeSkipIsolation() bool { return false }

func spikeAssetHandler(srv *web.Server, _ *context.Context) http.Handler {
	return srv.DesktopHandler()
}

func spikeOnDomReady(context.Context) {}
