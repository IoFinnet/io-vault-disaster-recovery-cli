// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package ziputils

import (
	"archive/zip"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
	"github.com/stretchr/testify/require"
)

// limitZipEntry is one entry of a test archive. mode, when set, is the entry's file mode (to make
// a symlink); method defaults to Deflate.
type limitZipEntry struct {
	name   string
	data   []byte
	mode   fs.FileMode
	method uint16
}

func writeLimitZip(t *testing.T, entries []limitZipEntry) string {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.method != 0 || e.mode != 0 {
			h.Method = e.method
		}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		fw, err := w.CreateHeader(h)
		require.NoError(t, err)
		_, err = fw.Write(e.data)
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	path := filepath.Join(t.TempDir(), "archive.zip")
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))
	return path
}

func processZip(t *testing.T, path string) error {
	t.Helper()
	files, err := ProcessZipFile(path)
	if len(files) > 0 {
		t.Cleanup(func() { os.RemoveAll(filepath.Dir(files[0])) })
	}
	return err
}

func TestProcessZipFile_RefusesZipBomb(t *testing.T) {
	// 32 MiB of one byte deflates past 1000:1. Under the .json size cap, so only the ratio
	// can refuse it, and it must do so from the directory, before extracting.
	bomb := append([]byte("{"), bytes.Repeat([]byte{' '}, 32<<20)...)
	err := processZip(t, writeLimitZip(t, []limitZipEntry{{name: "bomb.json", data: bomb}}))
	require.ErrorIs(t, err, limits.ErrExceeded)
	require.Contains(t, err.Error(), "compression ratio")
}

func TestProcessZipFile_RefusesOversizedEntry(t *testing.T) {
	// A .dr entry over its 64 MiB cap, stored uncompressed so the ratio does not trip first.
	if testing.Short() {
		t.Skip("writes a 65 MiB archive")
	}
	big := append([]byte("{"), bytes.Repeat([]byte{'a'}, limits.MaxDRFileBytes)...)
	err := processZip(t, writeLimitZip(t, []limitZipEntry{{name: "big.dr", data: big, method: zip.Store}}))
	require.ErrorIs(t, err, limits.ErrExceeded)
	require.Contains(t, err.Error(), "big.dr")
}

func TestProcessZipFile_RefusesTooManyEntries(t *testing.T) {
	if testing.Short() {
		t.Skip("writes an archive of 100001 entries")
	}
	entries := make([]limitZipEntry, limits.MaxZipEntries+1)
	for i := range entries {
		entries[i] = limitZipEntry{name: "d/", method: zip.Store}
	}
	path := writeLimitZip(t, entries)
	err := processZip(t, path)
	require.ErrorIs(t, err, limits.ErrExceeded)
	require.Contains(t, err.Error(), "number of entries")
	require.False(t, IsBundleZip(path))
	_, err = BundleDREntries(path)
	require.ErrorIs(t, err, limits.ErrExceeded)
}

func TestProcessZipFile_RefusesUnsafeEntries(t *testing.T) {
	valid := []byte(`{"vaults":{}}`)
	for name, entry := range map[string]limitZipEntry{
		"parent traversal": {name: "../escape.json", data: valid},
		"inner traversal":  {name: "a/../../escape.json", data: valid},
		"absolute path":    {name: "/tmp/escape.json", data: valid},
		"backslash":        {name: `..\escape.json`, data: valid},
		"symlink":          {name: "link.json", data: []byte("/etc/passwd"), mode: fs.ModeSymlink | 0o777, method: zip.Store},
	} {
		t.Run(name, func(t *testing.T) {
			err := processZip(t, writeLimitZip(t, []limitZipEntry{{name: "ok.json", data: valid}, entry}))
			require.Error(t, err)
			require.Contains(t, err.Error(), "refusing the archive")
		})
	}
}

func TestProcessZipFile_RefusesNestedZip(t *testing.T) {
	inner, err := os.ReadFile(writeLimitZip(t, []limitZipEntry{{name: "a.json", data: []byte(`{}`)}}))
	require.NoError(t, err)
	err = processZip(t, writeLimitZip(t, []limitZipEntry{{name: "inner.zip", data: inner}}))
	require.Error(t, err)
	require.Contains(t, err.Error(), "nested archives are not supported")
}

// BONY-710: one signer's backup copied into two folders is the same file, not a conflict.
func TestProcessZipFile_SameFileInTwoFolders(t *testing.T) {
	content := []byte(`{"vaults":{}}`)
	files, err := ProcessZipFile(writeLimitZip(t, []limitZipEntry{
		{name: "signer-a/backup.json", data: content},
		{name: "copy/backup.json", data: content},
	}))
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(filepath.Dir(files[0])) })
	require.Len(t, files, 1)
}

func TestProcessZipFile_EmptyEntryIsAnError(t *testing.T) {
	err := processZip(t, writeLimitZip(t, []limitZipEntry{{name: "empty.json"}}))
	require.ErrorContains(t, err, "empty")
}

func TestOpenZip_RefusesOversizedArchiveWithoutReading(t *testing.T) {
	// A sparse file: over the cap on disk, and not even a valid archive.
	path := filepath.Join(t.TempDir(), "huge.zip")
	f, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(limits.MaxArchiveBytes+1))
	require.NoError(t, f.Close())

	_, err = OpenZip(path)
	require.ErrorIs(t, err, limits.ErrExceeded)
	require.Contains(t, err.Error(), "2 GiB")
}

func TestCheckEntryPath(t *testing.T) {
	for _, ok := range []string{"a.json", "dir/a.dr", "dir/./a.dr"} {
		_, err := CheckEntryPath(ok)
		require.NoError(t, err, ok)
	}
	for _, bad := range []string{"../a.json", "/a.json", `a\b.json`, "a/../../b.json", "C:a.json", "c:/a.json", "Z:x/a.dr"} {
		_, err := CheckEntryPath(bad)
		require.Error(t, err, bad)
	}
}
