// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
)

// Manifest format versions written by the Virtual Signer's `signerctl share backup` that this
// tool reads. Every one of them carries the per-file hashes and the per-vault current request id
// the recovery uses; they differ only in fields described on manifestWire.
const (
	minManifestFormatVersion = 2
	maxManifestFormatVersion = 4
)

var (
	errUnsupportedManifestVersion = errors.New("unsupported bundle manifest version")
	errMalformedManifest          = errors.New("malformed bundle manifest")
)

// Vault integrity tokens the Virtual Signer records per vault (vaults[].integrity).
const (
	vaultIntegrityOK            = "ok"
	vaultIntegrityMissingShare  = "missing_share"
	vaultIntegrityCorruptShare  = "corrupt_share" // formatVersion 4 and later
	vaultIntegrityOrphan        = "orphan"
	vaultIntegrityIndeterminate = "indeterminate"
	vaultIntegrityUnavailable   = "unavailable"

	integrityStatusUnavailable = "unavailable"
)

// bundleManifest is the version-independent view of a manifest that the rest of the pipeline
// uses. Every field is advisory: the manifest is not authenticated.
type bundleManifest struct {
	FormatVersion int
	SignerID      string
	Integrity     manifestIntegrity
	Vaults        []manifestVault
}

// manifestIntegrity is the signer's share-integrity summary at backup time.
type manifestIntegrity struct {
	Status string // ok, degraded or unavailable
	Error  string // why the check was unavailable
	// ContentsError says why the signer could not verify the contents of its live shares.
	// Read from formatVersion 4 only.
	ContentsError string
}

type manifestVault struct {
	VaultID          string
	Integrity        string
	CurrentRequestID string // omitted for orphans and when the integrity check did not run
	Files            []manifestFile
}

type manifestFile struct {
	Path     string
	SHA256   string
	Bytes    int64
	Problems []string // omitted when healthy
}

// manifestWire is manifest.json as the Virtual Signer writes it. Changes by version:
//
//   - 2: signerId, integrity {status, error, vaults}, vaults[] {vaultId, integrity,
//     currentRequestId, files[] {path, sha256, bytes, envelope, problems}}.
//   - 3: adds the top-level wrappedKek. It is for restoring a signer, not for recovering a
//     vault key, so this tool does not read it. Adds the file problems
//     main-storage-copy-differs and file-too-large.
//   - 4: adds integrity.contentsVerified / integrity.contentsError (whether the signer could
//     check that its live shares decrypt) and the corrupt_share vault integrity.
//
// Fields this tool does not use (createdAt, integrity.vaults, files[].envelope, wrappedKek) are
// not decoded.
type manifestWire struct {
	FormatVersion int    `json:"formatVersion"`
	SignerID      string `json:"signerId"`
	Integrity     *struct {
		Status        string `json:"status"`
		Error         string `json:"error"`
		ContentsError string `json:"contentsError"`
	} `json:"integrity"`
	Vaults *[]struct {
		VaultID          string `json:"vaultId"`
		Integrity        string `json:"integrity"`
		CurrentRequestID string `json:"currentRequestId"`
		Files            []struct {
			Path     string   `json:"path"`
			SHA256   string   `json:"sha256"`
			Bytes    int64    `json:"bytes"`
			Problems []string `json:"problems"`
		} `json:"files"`
	} `json:"vaults"`
}

// parseBundleManifest decodes and validates manifest.json. Errors wrap
// errUnsupportedManifestVersion when the version is outside what this tool reads, and
// errMalformedManifest otherwise.
func parseBundleManifest(raw []byte) (*bundleManifest, error) {
	if err := limits.CheckJSONDepth(raw, "manifest"); err != nil {
		return nil, fmt.Errorf("%w: %w", errMalformedManifest, err)
	}
	var probe struct {
		FormatVersion *int `json:"formatVersion"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return nil, fmt.Errorf("%w: formatVersion is not an integer", errMalformedManifest)
		}
		return nil, fmt.Errorf("%w: not valid JSON: %w", errMalformedManifest, err)
	}
	if probe.FormatVersion == nil {
		return nil, fmt.Errorf("%w: formatVersion is missing", errMalformedManifest)
	}
	version := *probe.FormatVersion
	if version < minManifestFormatVersion {
		return nil, fmt.Errorf("%w: format version %d is older than this tool reads (%d to %d)",
			errUnsupportedManifestVersion, version, minManifestFormatVersion, maxManifestFormatVersion)
	}
	if version > maxManifestFormatVersion {
		return nil, fmt.Errorf("%w: format version %d is newer than this tool reads (%d to %d); use a newer recovery tool",
			errUnsupportedManifestVersion, version, minManifestFormatVersion, maxManifestFormatVersion)
	}

	var wire manifestWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, fmt.Errorf("%w: %w", errMalformedManifest, err)
	}
	m, err := wire.toModel()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errMalformedManifest, err)
	}
	return m, nil
}

// toModel validates the wire form and maps it to bundleManifest, reading each field only from
// the versions that define it.
func (w *manifestWire) toModel() (*bundleManifest, error) {
	if w.SignerID == "" {
		return nil, errors.New("signerId is missing")
	}
	if w.Vaults == nil {
		return nil, errors.New("vaults is missing")
	}

	m := &bundleManifest{
		FormatVersion: w.FormatVersion,
		SignerID:      w.SignerID,
		Vaults:        make([]manifestVault, 0, len(*w.Vaults)),
	}
	if w.Integrity != nil {
		m.Integrity = manifestIntegrity{Status: w.Integrity.Status, Error: w.Integrity.Error}
		if w.FormatVersion >= 4 {
			m.Integrity.ContentsError = w.Integrity.ContentsError
		}
	}

	seenVaults := make(map[string]bool, len(*w.Vaults))
	seenPaths := make(map[string]bool)
	for i, wv := range *w.Vaults {
		if wv.VaultID == "" {
			return nil, fmt.Errorf("vaults[%d].vaultId is missing", i)
		}
		if seenVaults[wv.VaultID] {
			return nil, fmt.Errorf("vault %s is listed more than once", wv.VaultID)
		}
		seenVaults[wv.VaultID] = true

		v := manifestVault{
			VaultID:          wv.VaultID,
			Integrity:        wv.Integrity,
			CurrentRequestID: wv.CurrentRequestID,
			Files:            make([]manifestFile, 0, len(wv.Files)),
		}
		for j, wf := range wv.Files {
			if wf.Path == "" {
				return nil, fmt.Errorf("vault %s files[%d].path is missing", wv.VaultID, j)
			}
			// Same key the expander matches archive entries by.
			key := strings.ToLower(path.Clean(wf.Path))
			if seenPaths[key] {
				return nil, fmt.Errorf("file %q is listed more than once", wf.Path)
			}
			seenPaths[key] = true
			if wf.Bytes < 0 {
				return nil, fmt.Errorf("file %q has a negative size", wf.Path)
			}
			// Empty only for a file the signer left out of the bundle (file-too-large).
			if wf.SHA256 != "" && !isSHA256Hex(wf.SHA256) {
				return nil, fmt.Errorf("file %q has a sha256 that is not 64 hex digits", wf.Path)
			}
			v.Files = append(v.Files, manifestFile{
				Path: wf.Path, SHA256: wf.SHA256, Bytes: wf.Bytes, Problems: wf.Problems,
			})
		}
		m.Vaults = append(m.Vaults, v)
	}
	return m, nil
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// fileProblemMeanings explains the problem labels the Virtual Signer records per file.
var fileProblemMeanings = map[string]string{
	"envelope-parse-failed":     "the file is not a JSON envelope (torn, empty or corrupt)",
	"data-not-base64":           "its ciphertext is not valid base64",
	"ciphertext-too-short":      "its ciphertext is too short to decrypt",
	"path-envelope-mismatch":    "its envelope's vault, request or curve disagrees with its path",
	"main-storage-copy-differs": "the signer held a different copy of it in main storage",
	"file-too-large":            "it was over the signer's size limit and left out of the bundle",
}

const problemFileTooLarge = "file-too-large"

// describeProblems renders problem labels with their meaning, e.g.
// `data-not-base64 (its ciphertext is not valid base64)`. Unknown labels are kept as is.
func describeProblems(problems []string) string {
	parts := make([]string, 0, len(problems))
	for _, p := range problems {
		if meaning, ok := fileProblemMeanings[p]; ok {
			parts = append(parts, fmt.Sprintf("%s (%s)", p, meaning))
			continue
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, ", ")
}

// integrityWarnings reports what the signer's share-integrity check recorded at backup time.
// It is about the signer's live shares, not the bundled .dr files, but it explains why a
// vault may be short on shares or have no current request id.
func integrityWarnings(m *bundleManifest, sourceID string) []Warning {
	if m == nil {
		return nil
	}

	var warnings []Warning
	add := func(vaultID, message string) {
		warnings = append(warnings, Warning{
			Code: WarningManifestIntegrity, SourceID: sourceID, VaultID: vaultID, Message: message,
		})
	}

	if m.Integrity.Status == integrityStatusUnavailable {
		reason := m.Integrity.Error
		if reason == "" {
			reason = "no reason recorded"
		}
		add("", fmt.Sprintf("the signer's share-integrity check did not run when this backup was made (%s); "+
			"current request ids are not known, so the reshare is chosen from the .dr files", reason))
	}
	if m.Integrity.ContentsError != "" {
		add("", fmt.Sprintf("the signer could not verify that its live shares decrypt when this backup was made (%s)",
			m.Integrity.ContentsError))
	}

	for _, v := range m.Vaults {
		switch v.Integrity {
		case "", vaultIntegrityOK, vaultIntegrityOrphan:
		case vaultIntegrityUnavailable:
			if m.Integrity.Status != integrityStatusUnavailable {
				add(v.VaultID, "the signer's share-integrity check did not run for this vault when this backup was made")
			}
		case vaultIntegrityMissingShare:
			add(v.VaultID, "at backup time the signer had no live share for this vault (integrity missing_share); "+
				"its .dr files may not cover the current reshare")
		case vaultIntegrityCorruptShare:
			add(v.VaultID, "at backup time the signer's live share for this vault was not usable (integrity corrupt_share); "+
				"its .dr files were bundled as they were and are checked again when decrypted")
		case vaultIntegrityIndeterminate:
			add(v.VaultID, "at backup time the signer could not tell whether it holds a share for this vault (integrity indeterminate)")
		default:
			add(v.VaultID, fmt.Sprintf("at backup time the signer reported integrity %q for this vault", v.Integrity))
		}
	}
	return warnings
}
