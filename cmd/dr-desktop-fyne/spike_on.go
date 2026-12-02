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

// spikeOnShow: DR_SPIKE_SELFTEST names the same plan the Wails selftest uses. The files are added
// and their phrases typed through the real widgets, Verify runs, the report is logged and the app
// quits.
func spikeOnShow(a fyne.App, u *recoveryUI) {
	planPath := os.Getenv("DR_SPIKE_SELFTEST")
	if planPath == "" {
		return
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
	a.Lifecycle().SetOnStarted(func() {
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
				a.Quit()
			})
		})
	})
}
