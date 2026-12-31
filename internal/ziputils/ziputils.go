// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package ziputils

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/tempdir"
	errors2 "github.com/pkg/errors"
)

// IsZipFile checks if a file is a ZIP archive based on file extension
func IsZipFile(filename string) bool {
	return strings.ToLower(filepath.Ext(filename)) == ".zip"
}

// allowedZipExtensions are the file extensions ProcessZipFile accepts inside a flat ZIP archive:
// ".json" for legacy mnemonic-encrypted vault backups (mobile app exports), ".dr" for Virtual
// Signer disaster-recovery share files. Both are JSON documents, so both get the same
// first-byte-is-'{' sanity check below.
var allowedZipExtensions = map[string]bool{".json": true, ".dr": true}

// IsIgnoredZipEntry reports whether a ZIP entry is OS-generated metadata rather
// than recovery payload. macOS Finder / Archive Utility inject a "__MACOSX/"
// folder of AppleDouble "._" resource-fork files (and ".DS_Store" entries) when
// creating archives; none of these are vault data and they must be skipped so a
// macOS-created ZIP of otherwise-flat files is still accepted.
func IsIgnoredZipEntry(name string) bool {
	if strings.HasPrefix(name, "__MACOSX/") || strings.Contains(name, "/__MACOSX/") {
		return true
	}
	base := path.Base(name)
	return strings.HasPrefix(base, "._") || base == ".DS_Store"
}

// OpenZip opens a ZIP archive after checking, from the file system and the archive's directory
// only, that it is within limits.MaxArchiveBytes and limits.MaxZipEntries. Every reader of an
// input archive goes through it.
func OpenZip(zipPath string) (*zip.ReadCloser, error) {
	name := filepath.Base(zipPath)
	info, err := os.Stat(zipPath)
	if err != nil {
		return nil, errors2.Errorf("unable to open ZIP file `%s`: %s", name, fileutils.StripPathFromError(err))
	}
	if info.Size() > limits.MaxArchiveBytes {
		return nil, limits.Exceeded(fmt.Sprintf("ZIP file `%s`", name), limits.MaxArchiveBytes, "")
	}
	reader, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, errors2.Errorf("unable to open ZIP file `%s`: %s", name, fileutils.StripPathFromError(err))
	}
	if len(reader.File) > limits.MaxZipEntries {
		reader.Close()
		return nil, limits.Exceeded(fmt.Sprintf("the number of entries in ZIP file `%s`", name), limits.MaxZipEntries, "entries")
	}
	return reader, nil
}

// IsNestedArchive reports whether a ZIP entry is itself an archive. Nested archives are never
// read.
func IsNestedArchive(name string) bool {
	return IsZipFile(name)
}

// CheckEntryPath refuses an entry name that could escape the extraction directory: an absolute
// path, a ".." element, a Windows drive or reserved name, or a backslash (a separator on
// Windows). It returns the cleaned name. The drive check is made on every OS (filepath.IsLocal
// knows drives only on Windows), so an archive is judged the same wherever it is opened.
func CheckEntryPath(name string) (string, error) {
	cleaned := path.Clean(name)
	if strings.Contains(name, `\`) || !filepath.IsLocal(cleaned) || hasDrivePrefix(cleaned) {
		return "", fmt.Errorf("entry %q has an unsafe path", name)
	}
	return cleaned, nil
}

// hasDrivePrefix reports whether name starts like a Windows drive ("C:", "c:x").
func hasDrivePrefix(name string) bool {
	return len(name) >= 2 && name[1] == ':' && (name[0]|0x20 >= 'a' && name[0]|0x20 <= 'z')
}

// IsBundleZip reports whether zipPath is a Virtual Signer bundle: a .zip archive
// with a root entry named "manifest.json" (exact, case-sensitive). Presence only —
// content is checked later. The extension check short-circuits so non-zip paths
// never pay the archive open. An archive over the limits is not a bundle; reading it as a
// legacy ZIP then reports the limit.
func IsBundleZip(zipPath string) bool {
	if !IsZipFile(zipPath) {
		return false
	}
	reader, err := OpenZip(zipPath)
	if err != nil {
		return false
	}
	defer reader.Close()

	for _, f := range reader.File {
		if !f.FileInfo().IsDir() && path.Clean(f.Name) == "manifest.json" {
			return true
		}
	}
	return false
}

// BundleDREntries lists the .dr files of a Virtual Signer bundle, as cleaned paths inside the
// archive, so a frontend can show them before recovery. It reads only the archive's directory
// and extracts nothing: the recovery pipeline extracts and checks the bundle later. Entries the
// pipeline does not read as .dr files (directories, OS metadata, non-regular entries, unsafe
// paths, other extensions) are left out. Names come from an untrusted archive.
func BundleDREntries(zipPath string) ([]string, error) {
	reader, err := OpenZip(zipPath)
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	var names []string
	for _, f := range reader.File {
		if f.FileInfo().IsDir() || IsIgnoredZipEntry(f.Name) || !f.Mode().IsRegular() {
			continue
		}
		name, err := CheckEntryPath(f.Name)
		if err != nil || !strings.EqualFold(path.Ext(name), ".dr") {
			continue
		}
		names = append(names, name)
	}
	return names, nil
}

// entryCap is the most bytes a flat-archive entry may hold once extracted: the cap of the file
// type it carries.
func entryCap(name string) int64 {
	if strings.EqualFold(path.Ext(name), ".dr") {
		return limits.MaxDRFileBytes
	}
	return limits.MaxJSONBackupBytes
}

// ProcessZipFile extracts the JSON and .dr files of a legacy (flat) ZIP archive to a new
// temporary directory and returns their paths, or an error if the ZIP isn't valid. Every limit
// is checked from the archive's directory before anything is extracted, then enforced again
// while decompressing:
//   - entry count, on-disk size (OpenZip);
//   - only .json and .dr entries; a nested archive, an unsafe path or a link is refused;
//   - each entry's size cap (by file type) and compression ratio;
//   - the archive's total decompressed size.
//
// Files are extracted flat, by base name. Two entries with the same base name in different
// folders are accepted when their content is identical (the second is skipped) and refused
// otherwise, since a flat directory can hold only one of them.
func ProcessZipFile(zipPath string) ([]string, error) {
	zipName := filepath.Base(zipPath)
	reader, err := OpenZip(zipPath)
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	// First pass: check every entry from the directory, before extracting anything.
	// Directory structure is ignored: any .json/.dr file at any depth is payload, and OS
	// metadata (macOS __MACOSX/._* and .DS_Store) is skipped.
	var payload []*zip.File
	var declaredTotal uint64
	paths := make(map[string]string) // cleaned, lower-cased entry path -> its name
	for _, f := range reader.File {
		if f.FileInfo().IsDir() || IsIgnoredZipEntry(f.Name) {
			continue
		}
		if IsNestedArchive(f.Name) {
			return nil, errors2.Errorf("ZIP file `%s` contains another archive (`%s`) - nested archives are not supported; extract it and supply its files", zipName, f.Name)
		}
		if !allowedZipExtensions[strings.ToLower(path.Ext(f.Name))] {
			return nil, errors2.Errorf("ZIP file `%s` contains non-JSON files - only .json and .dr files are supported", zipName)
		}
		cleaned, err := CheckEntryPath(f.Name)
		if err != nil {
			return nil, errors2.Errorf("ZIP file `%s`: %s - refusing the archive", zipName, err)
		}
		// Two entries at the same path (case aside, as on Windows and macOS): which one is meant is
		// ambiguous, so the archive is refused before anything is extracted. The same file in two
		// different folders is still accepted below.
		if prev, ok := paths[strings.ToLower(cleaned)]; ok {
			return nil, errors2.Errorf("ZIP file `%s` has two entries at the same path (`%s` and `%s`) - refusing the archive", zipName, prev, f.Name)
		}
		paths[strings.ToLower(cleaned)] = f.Name
		if !f.Mode().IsRegular() {
			return nil, errors2.Errorf("ZIP file `%s`: entry %q is a link or special file - refusing the archive", zipName, f.Name)
		}
		if err := checkEntrySize(zipName, f); err != nil {
			return nil, err
		}
		declaredTotal += f.UncompressedSize64
		if declaredTotal > uint64(limits.MaxZipUncompressedBytes) {
			return nil, limits.Exceeded(fmt.Sprintf("the uncompressed size of ZIP file `%s`", zipName), limits.MaxZipUncompressedBytes, "")
		}
		payload = append(payload, f)
	}
	if len(payload) == 0 {
		return nil, errors2.Errorf("ZIP file `%s` does not contain any JSON files", zipName)
	}

	tempDir, err := tempdir.MkdirTemp("zip-")
	if err != nil {
		return nil, errors2.Errorf("unable to create temporary directory: %s", err)
	}
	extractedFiles, err := extractFlat(zipName, payload, tempDir)
	if err != nil {
		os.RemoveAll(tempDir)
		return nil, err
	}
	return extractedFiles, nil
}

// checkEntrySize refuses an entry whose declared size is over its file type's cap or whose
// declared compression ratio is over limits.MaxCompressionRatio.
func checkEntrySize(zipName string, f *zip.File) error {
	if f.UncompressedSize64 > uint64(entryCap(f.Name)) {
		return limits.Exceeded(fmt.Sprintf("entry %q of ZIP file `%s`", f.Name, zipName), entryCap(f.Name), "")
	}
	if f.UncompressedSize64 > uint64(limits.EntryReadLimit(f.CompressedSize64)) {
		return limits.Exceeded(fmt.Sprintf("the compression ratio of entry %q of ZIP file `%s`", f.Name, zipName), limits.MaxCompressionRatio, "to 1")
	}
	return nil
}

// extractFlat extracts payload entries into dir by base name, enforcing each entry's cap and
// ratio and the archive's total while decompressing.
func extractFlat(zipName string, payload []*zip.File, dir string) ([]string, error) {
	type seenFile struct {
		name string
		sum  [sha256.Size]byte
	}
	extractedFiles := make([]string, 0, len(payload))
	// Compare base names case-insensitively: "share.json" and "SHARE.JSON" are one file on
	// common case-insensitive filesystems (default macOS/Windows).
	seen := make(map[string]seenFile)
	var total int64

	for _, f := range payload {
		limit := min(entryCap(f.Name), limits.EntryReadLimit(f.CompressedSize64), limits.MaxZipUncompressedBytes-total)
		content, err := readEntry(f, limit)
		if err != nil {
			return nil, errors2.Errorf("unable to extract file `%s` from ZIP file `%s`: %s", f.Name, zipName, err)
		}
		total += int64(len(content))

		if len(content) == 0 || content[0] != '{' {
			first := "empty"
			if len(content) > 0 {
				first = fmt.Sprintf("%q", content[:1])
			}
			return nil, errors2.Errorf("⚠ invalid file format in ZIP archive, expecting JSON files. File `%s` first char is %s", f.Name, first)
		}

		base := path.Base(f.Name)
		key := strings.ToLower(base)
		sum := sha256.Sum256(content)
		if prev, ok := seen[key]; ok {
			if prev.sum == sum {
				continue // the same file in two folders: one copy is enough
			}
			return nil, errors2.Errorf("ZIP file `%s` contains different files with the same name `%s` (`%s` and `%s`) - rename them so each file name is unique", zipName, base, prev.name, f.Name)
		}
		seen[key] = seenFile{name: f.Name, sum: sum}

		extractPath := filepath.Join(dir, base)
		if err := os.WriteFile(extractPath, content, fileutils.PermissionOwnerRW); err != nil {
			return nil, errors2.Errorf("unable to create extracted file `%s`: %s", base, fileutils.StripPathFromError(err))
		}
		extractedFiles = append(extractedFiles, extractPath)
	}
	return extractedFiles, nil
}

// readEntry decompresses one entry, refusing it once more than limit bytes come out.
func readEntry(f *zip.File, limit int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if n > limit {
		return nil, limits.Exceeded("its decompressed size", limit, "")
	}
	return buf.Bytes(), nil
}
