// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"bytes"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
	"github.com/stretchr/testify/require"
)

// BONY-710: two signers' backups often share a file name. Each upload is kept in a directory of
// its own, so the second never overwrites the first.
func TestSaveUpload_SameNameKeptApart(t *testing.T) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, content := range []string{`{"signer":"a"}`, `{"signer":"b"}`} {
		fw, err := mw.CreateFormFile("files", "backup.json")
		require.NoError(t, err)
		_, err = fw.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, mw.Close())

	req := httptest.NewRequest("POST", "/api/list-vaults", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	require.True(t, parseUpload(rec, req))

	s := &Server{tempDir: t.TempDir()}
	var paths []string
	for _, fh := range req.MultipartForm.File["files"] {
		path, dir, err := s.saveUpload(fh)
		require.NoError(t, err)
		require.Equal(t, dir, filepath.Dir(path))
		require.Equal(t, "backup.json", filepath.Base(path))
		paths = append(paths, path)
	}
	require.NotEqual(t, paths[0], paths[1])
	a, err := os.ReadFile(paths[0])
	require.NoError(t, err)
	b, err := os.ReadFile(paths[1])
	require.NoError(t, err)
	require.Equal(t, `{"signer":"a"}`, string(a))
	require.Equal(t, `{"signer":"b"}`, string(b))
}

// The uploaded input files are summed as sent, archives at their compressed size, before any is
// saved or extracted.
func TestCheckUploadedTotal(t *testing.T) {
	half := int64(limits.MaxTotalInputBytes / 2)
	require.NoError(t, checkUploadedTotal([]*multipart.FileHeader{{Size: half}, {Size: half}}))

	err := checkUploadedTotal([]*multipart.FileHeader{{Size: half}, {Size: half + 1}})
	require.ErrorIs(t, err, limits.ErrExceeded)
	require.Contains(t, err.Error(), "total size of the input files")
}

// uploadWithKey builds an upload of a backup file of backupSize bytes and a private key file,
// the key first or last.
func uploadWithKey(t *testing.T, keyFirst bool, backupSize int) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	addKey := func() {
		fw, err := mw.CreateFormFile("privateKeyFile", "vs.pem")
		require.NoError(t, err)
		_, err = fw.Write([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))
		require.NoError(t, err)
	}
	if keyFirst {
		addKey()
	}
	fw, err := mw.CreateFormFile("files", "backup.json")
	require.NoError(t, err)
	_, err = fw.Write(bytes.Repeat([]byte("a"), backupSize))
	require.NoError(t, err)
	if !keyFirst {
		addKey()
	}
	require.NoError(t, mw.Close())
	req := httptest.NewRequest("POST", "/api/recover", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	require.True(t, parseUpload(rec, req))
	_, err = readPrivateKeysPEM(req)
	if err != nil {
		rec.Body.WriteString(err.Error())
	}
	return rec
}

// A private key never stays in a temporary file the form parser wrote. The parser keeps files in
// memory until 10 MiB is used and writes the rest to disk: a key that comes after a backup file
// filling almost all of it is removed and refused; one sent first is read from memory.
func TestReadPrivateKeysPEM_RefusesAKeyWrittenToDisk(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp) // where the form parser writes what does not fit in memory
	big := 10<<20 - 16      // leaves too little memory for the key that follows

	rec := uploadWithKey(t, false, big)
	require.Contains(t, rec.Body.String(), errKeyAfterFiles.Error())
	left, err := filepath.Glob(filepath.Join(tmp, "multipart-*"))
	require.NoError(t, err)
	for _, f := range left {
		raw, err := os.ReadFile(f)
		require.NoError(t, err)
		require.NotContains(t, string(raw), "PRIVATE KEY", "the key's temporary file was removed")
	}

	rec = uploadWithKey(t, true, big)
	require.Empty(t, rec.Body.String(), "a key sent first is read")
}
