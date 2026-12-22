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
