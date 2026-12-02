// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	uiinput "github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
)

// backupRow is one added backup file and the recovery phrase typed for it.
type backupRow struct {
	path     string
	mnemonic *widget.Entry
}

// recoveryUI is the Verify backup screen: add files, type each phrase, verify. Secrets stay in Go.
type recoveryUI struct {
	win     fyne.Window
	rows    []*backupRow
	list    *fyne.Container
	result  *widget.Label
	verifyB *widget.Button
}

func newRecoveryUI(w fyne.Window) *recoveryUI {
	u := &recoveryUI{win: w, list: container.NewVBox(), result: widget.NewLabel("")}
	u.result.Wrapping = fyne.TextWrapWord
	u.verifyB = widget.NewButton("Verify backup", func() { u.verify(nil) })
	return u
}

func (u *recoveryUI) content() fyne.CanvasObject {
	add := widget.NewButton("Add backup file…", func() {
		dialog.ShowFileOpen(func(rc fyne.URIReadCloser, err error) {
			if err != nil || rc == nil {
				return
			}
			rc.Close()
			u.addFile(rc.URI().Path())
		}, u.win)
	})
	header := widget.NewLabelWithStyle("Verify backup: check which files hold which vault share. No key is rebuilt.",
		fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	return container.NewBorder(
		container.NewVBox(header, widget.NewLabel("Network: blocked by the operating system"), container.NewHBox(add, u.verifyB)),
		nil, nil, nil,
		container.NewVSplit(container.NewVScroll(u.list), container.NewVScroll(u.result)),
	)
}

// addFile adds a backup with an empty, masked phrase field.
func (u *recoveryUI) addFile(path string) *backupRow {
	entry := widget.NewPasswordEntry()
	entry.SetPlaceHolder("24-word recovery phrase")
	row := &backupRow{path: path, mnemonic: entry}
	u.rows = append(u.rows, row)
	u.list.Add(container.NewBorder(nil, nil, widget.NewLabel(filepath.Base(path)), nil, entry))
	return row
}

// verify runs the pipeline off the UI thread and shows public results only. done, when set, gets
// the report (the selftest uses it).
func (u *recoveryUI) verify(done func(*recoverypipeline.VerifyReport, error)) {
	files := make(uiinput.VaultsDataFiles, 0, len(u.rows))
	for _, r := range u.rows {
		files = append(files, uiinput.VaultsDataFile{File: r.path, Mnemonics: strings.TrimSpace(r.mnemonic.Text)})
	}
	u.verifyB.Disable()
	u.result.SetText("Verifying…")
	go func() {
		report, err := verifyFiles(files)
		files.Zeroize()
		fyne.Do(func() {
			u.verifyB.Enable()
			u.result.SetText(formatReport(report, err))
			if done != nil {
				done(report, err)
			}
		})
	}()
}

func verifyFiles(files uiinput.VaultsDataFiles) (*recoverypipeline.VerifyReport, error) {
	presentation := recoverypipeline.ErrorPresentation{Path: filepath.Base}
	inputs, err := recoverypipeline.Discover(files, presentation)
	defer inputs.Close()
	if err != nil {
		return nil, err
	}
	return recoverypipeline.Verify(inputs, nil, presentation)
}

func formatReport(report *recoverypipeline.VerifyReport, err error) string {
	if err != nil {
		return "Verification failed: " + err.Error()
	}
	var b strings.Builder
	for _, v := range report.Vaults {
		fmt.Fprintf(&b, "%s  %s  shares %d / threshold %d", v.VaultID, v.Status, v.SharesCounted, v.Threshold)
		if v.Message != "" {
			fmt.Fprintf(&b, "  (%s)", v.Message)
		}
		b.WriteString("\n")
	}
	for _, w := range report.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", w)
	}
	return b.String()
}
