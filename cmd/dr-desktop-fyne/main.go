// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Command dr-desktop-fyne is the second BONY-3613 spike: a native Go UI (Fyne) with no webview and
// no JavaScript, calling the recovery pipeline directly, inside the same OS network jail as the
// Wails prototype. Not for release.
//
// The test switches (no isolation, selftest) exist only in builds with the "spike" tag.
package main

import (
	"log"
	"os"

	"fyne.io/fyne/v2"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/netjail"
)

const appID = "com.iofinnet.dr-desktop-fyne-spike"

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

	a := newApp()
	w := a.NewWindow("io.finnet Key Recovery Tool")
	ui := newRecoveryUI(w)
	w.SetContent(ui.content())
	w.Resize(fyne.NewSize(900, 640))
	if spikeOnShow(a, ui) {
		return
	}
	w.ShowAndRun()
}
