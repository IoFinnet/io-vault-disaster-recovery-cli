// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build spike

package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/test"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
)

// spikeSkipIsolation: DR_SPIKE_BASELINE=1 runs without the jail, to compare behaviour.
func spikeSkipIsolation() bool {
	if os.Getenv("DR_SPIKE_BASELINE") == "1" {
		log.Print("SPIKE BASELINE: running WITHOUT network isolation")
		return true
	}
	return false
}

// DR_SPIKE_HEADLESS=1 swaps the GLFW driver for Fyne's in-memory test driver: same widgets and
// pipeline, but no OpenGL window. Needed on CI macOS runners, which have no OpenGL pixel format.
func headless() bool { return os.Getenv("DR_SPIKE_HEADLESS") == "1" }

func newApp() fyne.App {
	if headless() {
		log.Print("SPIKE HEADLESS: Fyne test driver, no window")
		return test.NewApp()
	}
	return app.NewWithID(appID)
}

// spikeOnShow: DR_SPIKE_SELFTEST names the same plan the Wails selftest uses. The files are added
// and their phrases typed through the real widgets, Verify runs, the report is logged and the app
// quits. It returns true when it ran the selftest itself (headless), so main must not show the
// window.
func spikeOnShow(a fyne.App, u *recoveryUI) bool {
	planPath := os.Getenv("DR_SPIKE_SELFTEST")
	if planPath == "" {
		if headless() {
			select {} // idle, so listeners can be inspected
		}
		return false
	}
	raw, err := os.ReadFile(planPath)
	if err != nil {
		log.Fatalf("selftest: read plan: %v", err)
	}
	var plan struct {
		VaultID string `json:"vaultId"`
		Files   []struct {
			Path     string `json:"path"`
			Mnemonic string `json:"mnemonic"`
		} `json:"files"`
	}
	if err := json.Unmarshal(raw, &plan); err != nil {
		log.Fatalf("selftest: parse plan: %v", err)
	}
	done := make(chan struct{})
	run := func() {
		fyne.Do(func() {
			for _, f := range plan.Files {
				p := f.Path
				if !filepath.IsAbs(p) {
					p = filepath.Join(filepath.Dir(planPath), p)
				}
				u.addFile(p).mnemonic.SetText(f.Mnemonic)
			}
			log.Printf("selftest: window up, verifying %d files", len(plan.Files))
			u.verify(func(report *recoverypipeline.VerifyReport, err error) {
				out := map[string]any{"vaults": 0}
				if err != nil {
					out["error"] = err.Error()
				} else {
					out["vaults"] = len(report.Vaults)
					for _, v := range report.Vaults {
						if v.VaultID == plan.VaultID {
							out["status"] = v.Status
							out["sharesCounted"] = v.SharesCounted
							out["threshold"] = v.Threshold
						}
					}
				}
				j, _ := json.Marshal(out)
				log.Printf("selftest report: %s", j)
				close(done)
				a.Quit()
			})
		})
	}
	if headless() {
		run()
		<-done
		return true
	}
	a.Lifecycle().SetOnStarted(run)
	return false
}
