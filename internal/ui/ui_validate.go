// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package ui

import (
	"encoding/json"
	"fmt"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/config"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ziputils"
	errors2 "github.com/pkg/errors"
)

// ValidateExportFilename validates and sanitizes an export filename.
// It strips directory components, rejects empty/null-byte/hidden/non-JSON filenames,
// and returns the cleaned bare filename.
func commonValidateExportFilename(filename string) (string, error) {
	filename = strings.TrimSpace(filename)
	if filename == "" {
		return "", errors2.New("export filename cannot be empty")
	}
	if strings.ContainsRune(filename, 0) {
		return "", errors2.New("export filename contains invalid characters")
	}
	justFileName := filepath.Base(filename)
	if justFileName == "." || justFileName == "/" || justFileName == "" {
		return "", errors2.New("export filename is invalid")
	}
	if strings.HasPrefix(justFileName, ".") {
		return "", errors2.Errorf("export filename cannot be a hidden file: %s", justFileName)
	}
	if !strings.EqualFold(filepath.Ext(justFileName), ".json") {
		return "", errors2.Errorf("export filename must have .json extension, got: %s", justFileName)
	}
	return filename, nil
}

func ValidateExportFilenameForCli(filename string) error {
	if fileutils.IsNetworkPath(filename) {
		return errors2.Errorf("⚠ export file `%s` is on a network share: save it on this computer", filename)
	}
	sanitized, err := commonValidateExportFilename(filename)
	if err != nil {
		return errors2.Errorf("⚠ %s", err)
	}
	if _, err := os.Stat(sanitized); err == nil {
		return errors2.Errorf("⚠ export filename already exists: %s", sanitized)
	}
	return nil
}

// ScopeExportPath validates the filename, scopes it to the given base directory under a random subfolder each time
// Used by web mode to confine exported files to the server's temp directory.
func ScopeExportPathForWeb(filename string, baseDir string) (string, error) {
	sanitized, err := commonValidateExportFilename(filename)
	if err != nil {
		return "", err
	}
	justFileName := filepath.Base(sanitized)
	if sanitized != justFileName {
		return "", errors2.Errorf("export filename cannot include directory components: %s", filename)
	}
	// Already implied by the check above; stated as well because it is the check static analysis
	// (CodeQL go/path-injection) recognises for a path built from request data.
	if strings.Contains(justFileName, "..") {
		return "", errors2.Errorf("export filename cannot contain '..': %s", filename)
	}

	uniqueSubfolder, err := os.MkdirTemp(baseDir, "req-")
	if err != nil {
		log.Printf("⚠ failed to create temporary subfolder under %s: %v", baseDir, err)
		return "", errors2.Errorf("failed to create temporary subfolder: %v", err)
	}

	fullPath := filepath.Join(uniqueSubfolder, justFileName)
	if _, err := os.Stat(fullPath); err == nil {
		// This error should not be possible to happen because the subfolder is random every time, but just in case, log it and return an error
		log.Printf("⚠ export filename already exists in the temporary directory: %s", fullPath)
		return "", errors2.Errorf("⚠ export filename already exists in the temporary directory: %s", filename)
	}
	return fullPath, nil
}

// The WORDS constant is defined in ui.go (24)

func (v VaultsDataFile) ValidateMnemonics() error {
	phrase := cleanMnemonicInput(v.Mnemonics)
	return ValidateMnemonics(phrase)
}

// ValidateMnemonics validates that the provided mnemonic has exactly WORDS number of words
func ValidateMnemonics(mnemonic string) error {
	words := strings.Split(mnemonic, " ")
	if len(words) != WORDS {
		return errors2.Errorf("⚠ wanted %d phrase words but got %d", WORDS, len(words))
	}
	return nil
}

// validatePrivateKeyFile checks that a private key path is an existing, readable file. The -keys
// flag and the interactive key prompt share it, so both reject the same paths with the same error.
func validatePrivateKeyFile(path string) error {
	if fileutils.IsNetworkPath(path) {
		return errors2.Errorf("private key file `%s` is on a network share: copy it to this computer first", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return errors2.Errorf("unable to see private key file `%s` - does it exist?: %s", path, err)
	}
	if info.IsDir() {
		return errors2.Errorf("private key path `%s` is a directory", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return errors2.Errorf("unable to read private key file `%s`: %s", path, err)
	}
	_ = f.Close()
	return nil
}

func ValidateFiles(appConfig *config.AppConfig) error {
	files := appConfig.Filenames
	processedFiles := make([]string, 0)
	zipExtractedDirs := make([]string, 0)

	// If appConfig already has extracted dirs from a previous run, keep them
	if len(appConfig.ZipExtractedDirs) > 0 {
		zipExtractedDirs = append(zipExtractedDirs, appConfig.ZipExtractedDirs...)
	}

	// Check -keys paths up front, so a missing key is named before the mnemonics form runs.
	for _, keyFile := range appConfig.PrivateKeyFiles {
		if err := validatePrivateKeyFile(keyFile); err != nil {
			return errors2.Errorf("⚠ %s", err)
		}
	}

	// First pass: existence, dedupe, and classify. Bundle zips pass through unextracted
	// (expanded later by the recovery pipeline); incompatible mixes are rejected here.
	uniqueFiles := make(map[string]struct{})
	hasDR := false
	var firstZipFile, firstLooseFile, firstBundleFile string
	// Summed size of the files as given, archives at their size on disk (see limits.MaxTotalInputBytes).
	var totalBytes int64

	for _, file := range files {
		if fileutils.IsNetworkPath(file) {
			return errors2.Errorf("⚠ `%s` is on a network share: copy it to this computer first", file)
		}
		// Verify file exists
		info, err := os.Stat(file)
		if err != nil {
			return errors2.Errorf("⚠ unable to see file `%s` - does it exist?: %s", file, err)
		}
		if info.Mode().IsRegular() {
			totalBytes += info.Size()
		}

		// Prevent duplicates
		if _, ok := uniqueFiles[file]; ok {
			return errors2.Errorf("⚠ duplicate file `%s`", file)
		}
		uniqueFiles[file] = struct{}{}

		switch {
		case ziputils.IsBundleZip(file):
			if firstBundleFile == "" {
				firstBundleFile = file
			}
		case ziputils.IsZipFile(file):
			if firstZipFile == "" {
				firstZipFile = file
			}
		default:
			if firstLooseFile == "" {
				firstLooseFile = file
			}
			if isDRFile(file) {
				hasDR = true
			}
		}
	}

	// Checked before any legacy ZIP below is replaced by its extracted files: what an archive
	// expands to counts against the ZIP limits, not this one.
	if err := limits.CheckTotalInputBytes(totalBytes); err != nil {
		return fmt.Errorf("⚠ %w", err)
	}

	hasBundle := firstBundleFile != ""
	hasLegacyZip := firstZipFile != ""
	hasLoose := firstLooseFile != ""

	if hasBundle && hasLegacyZip {
		return errors2.Errorf("⚠ cannot mix a Virtual Signer bundle zip with a legacy vault-export ZIP. '%s' is a Virtual Signer bundle (contains manifest.json) and '%s' is a legacy ZIP of JSON exports. Please recover them in separate runs.",
			firstBundleFile, firstZipFile)
	}

	if hasLegacyZip && hasLoose {
		return errors2.Errorf("⚠ cannot mix ZIP and JSON files. Found ZIP file '%s' and JSON file '%s'. Please provide either all JSON files or all ZIP files.",
			firstZipFile, firstLooseFile)
	}

	// Process files. Past the mix checks above, either every zip is a bundle or
	// every zip is a legacy archive, so the cheap extension check is enough here.
	for _, file := range files {
		if hasBundle && ziputils.IsZipFile(file) {
			processedFiles = append(processedFiles, file)
			continue
		}
		// Process ZIP files
		if ziputils.IsZipFile(file) {
			extractedFiles, err := ziputils.ProcessZipFile(file)
			if err != nil {
				return err
			}

			// Record on appConfig right away, so a later ZIP failing in this loop
			// doesn't lose track of dirs already extracted.
			if len(extractedFiles) > 0 {
				extractDir := filepath.Dir(extractedFiles[0])
				zipExtractedDirs = append(zipExtractedDirs, extractDir)
				appConfig.ZipExtractedDirs = zipExtractedDirs
			}

			// Add extracted files to the processed list
			processedFiles = append(processedFiles, extractedFiles...)
		} else {
			// Add regular files to the processed list
			processedFiles = append(processedFiles, file)
		}
	}

	// Update appConfig with the processed files (original + extracted from ZIP)
	appConfig.Filenames = processedFiles
	appConfig.ZipExtractedDirs = zipExtractedDirs

	// Second pass: validate all files are readable and proper JSON.
	// Virtual Signer .dr files are opaque encrypted binary blobs, not JSON, so they're exempt
	// from the JSON-shape check; they're validated by attempting decryption in runTool instead.
	// Bundle zips are likewise not JSON; validated during pipeline expansion.
	for _, file := range processedFiles {
		// Only bundle zips survive to here as .zip (legacy zips were replaced by
		// their extracted contents above).
		if ziputils.IsZipFile(file) {
			continue
		}
		if isDRFile(file) {
			f, err := os.Open(file)
			if err != nil {
				cleanupZipExtractedDirs(zipExtractedDirs)
				return errors2.Errorf("unable to read file `%s`: %s", file, err)
			}
			_ = f.Close()
			continue
		}

		content, err := limits.ReadFile(file, limits.MaxJSONBackupBytes, fmt.Sprintf("backup file `%s`", file))
		if err != nil {
			cleanupZipExtractedDirs(zipExtractedDirs)
			return errors2.Errorf("unable to read file `%s`: %s", file, err)
		}
		if len(content) == 0 {
			cleanupZipExtractedDirs(zipExtractedDirs)
			return errors2.Errorf("⚠ invalid file format, expecting json. file `%s` is empty", file)
		}
		if content[0] != '{' {
			cleanupZipExtractedDirs(zipExtractedDirs)
			return errors2.Errorf("⚠ invalid file format, expecting json. first char is %q", content[:1])
		}

		// Legacy flat-nonce JSON cannot mix with bundles or .dr (those select by request ID).
		// When either is present, hasLegacyZip is already false, so this never sees extracted-zip JSON.
		if (hasBundle || hasDR) && looksLikeLegacyFlatNonceJSON(content) {
			return errors2.Errorf("⚠ file '%s' is a legacy vault export (flat reshare-nonce format, no request IDs) and cannot be combined with Virtual Signer bundles or .dr files, which select shares by request ID. Please recover '%s' in a separate run with only its mnemonic.",
				file, file)
		}
	}

	return nil
}

func cleanupZipExtractedDirs(dirs []string) {
	for _, dir := range dirs {
		os.RemoveAll(dir)
	}
}

// looksLikeLegacyFlatNonceJSON reports whether vault-data JSON uses the legacy flat
// reshare-nonce shape. Must mirror recoverypipeline.VaultEntry.UnmarshalJSON: an entry
// is legacy iff it has no "requests" key. That package cannot be imported here (cycle);
// the peek test pins both implementations to the same fixtures. Non-vault JSON returns false.
func looksLikeLegacyFlatNonceJSON(content []byte) bool {
	var peek struct {
		Vaults map[string]map[string]json.RawMessage `json:"vaults"`
	}
	if err := json.Unmarshal(content, &peek); err != nil {
		return false
	}
	for _, entry := range peek.Vaults {
		if _, ok := entry["requests"]; !ok {
			return true
		}
	}
	return false
}

// CleanMnemonicInput processes a mnemonic phrase by removing line breaks and extra whitespace
func CleanMnemonicInput(input string) string {
	input = strings.Replace(input, "\n", "", -1)
	input = strings.Replace(input, "\r", "", -1)
	input = strings.TrimSpace(input)
	return input
}

// cleanMnemonicInput is an alias for CleanMnemonicInput for backward compatibility
func cleanMnemonicInput(input string) string {
	return CleanMnemonicInput(input)
}
