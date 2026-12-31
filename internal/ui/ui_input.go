// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package ui

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/config"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ziputils"
	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/list"
	errors2 "github.com/pkg/errors"
)

type (
	VaultsDataFile struct {
		File      string
		Mnemonics string
	}

	VaultsDataFiles []VaultsDataFile

	// MnemonicsFormModel is a struct that represents the model for the mnemonics entry.
	MnemonicsFormModel struct {
		filenames       []string
		totalFiles      int
		privateKeyFiles []string
	}
)

// isDRFile reports whether pathname is a Virtual Signer .dr file, identified by extension.
func isDRFile(pathname string) bool {
	return strings.EqualFold(filepath.Ext(pathname), ".dr")
}

// removes reference to mnemonic strings from the entry.
func (file *VaultsDataFile) Zeroize() {
	file.Mnemonics = ""
	file.File = ""
}

// removes reference to mnemonic strings from all the entries.
func (files *VaultsDataFiles) Zeroize() {
	for i := range *files {
		(*files)[i].Zeroize()
	}
}

func NewMnemonicsForm(config config.AppConfig) MnemonicsFormModel {
	return MnemonicsFormModel{
		filenames:       config.Filenames,
		totalFiles:      len(config.Filenames),
		privateKeyFiles: config.PrivateKeyFiles,
	}
}

func (m *MnemonicsFormModel) Run() (*VaultsDataFiles, error) {
	filesWithMnemonics := make(VaultsDataFiles, 0, len(m.filenames))

	// First pass: classify bundles (IsBundleZip does I/O — once per path here, the
	// later loop reuses the map).
	bundlePaths := make(map[string]struct{}, len(m.filenames))

	for _, pathname := range m.filenames {
		if ziputils.IsBundleZip(pathname) {
			bundlePaths[pathname] = struct{}{}
		}
	}

	// Now process the files
	for _, pathname := range m.filenames {
		if _, ok := bundlePaths[pathname]; ok {
			// Unextracted; decrypted with a private key, not a mnemonic.
			filesWithMnemonics = append(filesWithMnemonics, VaultsDataFile{File: pathname})
			continue
		}

		// .dr files are decrypted with a shared private key, not a per-file mnemonic; skip the prompt.
		if isDRFile(pathname) {
			filesWithMnemonics = append(filesWithMnemonics, VaultsDataFile{File: pathname})
			continue
		}

		// Process regular JSON files
		displayFileName := filepath.Base(pathname)

		input := huh.NewText().
			Key("phrase").
			Title(PlainTextf("Mnemonics for %q", displayFileName)).
			Description(PlainTextf("Enter the %d word phrase", WORDS)).
			Validate(func(input string) error {
				fileWithMnemonic := VaultsDataFile{File: pathname, Mnemonics: input}
				return fileWithMnemonic.ValidateMnemonics()
			})

		var form *huh.Form

		// Show the list of files added if there are more than one
		if len(filesWithMnemonics) > 0 {
			form = newForm(
				huh.NewGroup(
					huh.NewNote().Description(m.fileList(filesWithMnemonics)),
					input,
				),
			).WithTheme(huh.ThemeBase16())
		} else {
			form = newForm(huh.NewGroup(input)).WithTheme(huh.ThemeBase16())
		}

		err := runPrompt(form)
		if err != nil {
			return nil, err
		}

		mnemonics := form.GetString("phrase")
		if mnemonics == "" {
			return nil, fmt.Errorf("phrase for %s is empty", displayFileName)
		}

		f := VaultsDataFile{File: pathname, Mnemonics: mnemonics}
		filesWithMnemonics = append(filesWithMnemonics, f)
	}

	fmt.Println(m.fileList(filesWithMnemonics))
	fmt.Print("All mnemonics entered\n\n")

	if err := m.ensurePrivateKeyFile(filesWithMnemonics); err != nil {
		return nil, err
	}

	return &filesWithMnemonics, nil
}

// ensurePrivateKeyFile prompts once for one or more ML-KEM-768 private key PEM paths if any .dr
// file or Virtual Signer bundle is present and no path was already supplied via -keys/-private-key,
// then records them in the global config for main.go to read and load after this form returns.
// Remaining .zip entries here are bundles (legacy zips were expanded by ValidateFiles, before
// Run was ever called); IsZipFile is extension-only, so this does not re-open archives.
func (m *MnemonicsFormModel) ensurePrivateKeyFile(files VaultsDataFiles) error {
	needsKey := false
	for _, f := range files {
		if isDRFile(f.File) || ziputils.IsZipFile(f.File) {
			needsKey = true
			break
		}
	}
	if !needsKey || len(m.privateKeyFiles) > 0 {
		return nil
	}

	var input string
	field := huh.NewInput().
		Key("privateKeyFile").
		Title("Virtual Signer files detected").
		Description("Enter the path to the ML-KEM-768 private key PEM file, separate multiple paths with commas").
		Value(&input).
		Validate(func(value string) error {
			paths := strings.Split(value, ",")
			nonEmpty := false
			for _, path := range paths {
				path = strings.TrimSpace(path)
				if path == "" {
					continue
				}
				nonEmpty = true
				if err := validatePrivateKeyFile(path); err != nil {
					return err
				}
			}
			if !nonEmpty {
				return errors2.New("private key path cannot be empty")
			}
			return nil
		})
	form := newForm(huh.NewGroup(field)).WithTheme(huh.ThemeBase16())
	if err := runPrompt(form); err != nil {
		return err
	}

	// Repeated paths are dropped here for the same reason as in the -keys parser: one key should
	// be tried, and counted, once.
	var paths []string
	seen := make(map[string]bool)
	for _, path := range strings.Split(input, ",") {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		cleaned := filepath.Clean(path)
		if seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		paths = append(paths, path)
	}

	m.privateKeyFiles = paths
	config.GlobalConfig.PrivateKeyFiles = paths
	return nil
}

func (m *MnemonicsFormModel) fileList(filesWithMnemonics []VaultsDataFile) string {
	if len(filesWithMnemonics) == 0 {
		return ""
	}

	special := lipgloss.AdaptiveColor{Light: "#43BF6D", Dark: "#73F59F"}
	checklistEnumStyle := func(items list.Items, index int) lipgloss.Style {
		return lipgloss.NewStyle().
			Foreground(special).
			PaddingRight(1)
	}

	checklistEnum := func(items list.Items, index int) string {
		return "✓"
	}

	l := list.New().
		Enumerator(checklistEnum).
		EnumeratorStyleFunc(checklistEnumStyle)

	for i, f := range filesWithMnemonics {
		// Always use the precalculated total files count
		l = l.Item(PlainTextf("%s (file %d of %d)", filepath.Base(f.File), i+1, m.totalFiles))
	}

	return l.String()
}

/**
 * VaultPickerItem is a struct that represents the model for the vault picker form.
 */
type VaultPickerItem struct {
	VaultID        string
	Name           string
	Quorum         int
	LastRequestID  string
	NumberOfShares int
}

func RunVaultPickerForm(vaultsData []VaultPickerItem) (string, error) {
	var chosenVaultId string

	vaultSelectOptions := make([]huh.Option[string], len(vaultsData))
	for i, vault := range vaultsData {
		vaultSelectOptions[i] = huh.NewOption(PlainTextf("%s (%d/%d)", vault.Name, vault.NumberOfShares, vault.Quorum), vault.VaultID)
	}
	form := newForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("Select a vault").
				Options(vaultSelectOptions...).
				Value(&chosenVaultId),
		),
	).WithTheme(huh.ThemeBase16())
	err := runPrompt(form)
	if err != nil {
		return "", errors2.Wrapf(err, "unable to run form")
	}
	if chosenVaultId == "" {
		fmt.Println("No vault selected")
		return "", errors2.Errorf("No vault selected")
	}
	return chosenVaultId, nil
}

// ConfirmPlaintextExport asks whether to write plain-text private keys to path. where, when not
// empty, says the folder looks like a synced or shared one. The answer starts at no. An error (no
// terminal to ask on, end of input, an interrupt) is returned as is; the caller treats it as a no.
func ConfirmPlaintextExport(path, where string) (bool, error) {
	confirmed := false
	description := "Anyone who can read this file can move the funds. Keep it on this machine and delete it once the funds are moved."
	if where != "" {
		description = PlainTextf("It is in what looks like %s, which may be copied off this machine. %s", where, description)
	}
	form := newForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title(PlainTextf("Write plain-text private keys to %s?", path)).
				Description(description).
				Affirmative("Write it there").
				Negative("Stop").
				Value(&confirmed),
		),
	).WithTheme(huh.ThemeBase16())
	if err := runPrompt(form); err != nil {
		return false, err
	}
	return confirmed, nil
}
