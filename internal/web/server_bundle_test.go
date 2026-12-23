// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/vsbundletest"
	"github.com/stretchr/testify/require"
)

// newTestServer returns a server whose handlers the tests call through its real routes, without
// listening on a port.
func newTestServer(t *testing.T) *Server {
	t.Helper()
	s, err := NewServer(ServerConfig{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Stop()) })
	return s
}

// formFile is one file part of a multipart request.
type formFile struct {
	field, path string
	data        []byte // used instead of reading path, which then only names the part
}

// postForm sends a multipart POST to the server's routes, as the page does, and returns the
// response.
func postForm(t *testing.T, s *Server, target string, files []formFile, values map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, f := range files {
		data := f.data
		if data == nil {
			var err error
			data, err = os.ReadFile(f.path)
			require.NoError(t, err)
		}
		part, err := mw.CreateFormFile(f.field, filepath.Base(f.path))
		require.NoError(t, err)
		_, err = part.Write(data)
		require.NoError(t, err)
	}
	for k, v := range values {
		require.NoError(t, mw.WriteField(k, v))
	}
	require.NoError(t, mw.Close())

	req := httptest.NewRequest(http.MethodPost, target, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	return rec
}

// bundleForm returns the scenario's bundles as "files" parts, plus its private key.
func bundleForm(t *testing.T, s *vsbundletest.Scenario) []formFile {
	t.Helper()
	var files []formFile
	for _, p := range s.WriteZips(t, t.TempDir()) {
		files = append(files, formFile{field: "files", path: p})
	}
	return append(files, formFile{field: "privateKeyFile", path: "private.pem", data: s.KeyPEM})
}

func postRecover(t *testing.T, srv *Server, files []formFile, vaultID string) RecoveryResult {
	t.Helper()
	rec := postForm(t, srv, "/api/recover", files, map[string]string{"vaultId": vaultID})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var res RecoveryResult
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
	return res
}

// requireNoRequestFiles checks that a request left nothing behind: no upload or bundle dir in
// the server's temp dir and none tracked for Stop.
func requireNoRequestFiles(t *testing.T, srv *Server) {
	t.Helper()
	entries, err := os.ReadDir(srv.tempDir)
	require.NoError(t, err)
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	require.Empty(t, left, "uploads and bundle dirs are removed after the request")
	srv.zipExtractedDirsMu.Lock()
	defer srv.zipExtractedDirsMu.Unlock()
	require.Empty(t, srv.zipExtractedDirs)
}

func legacyZipPath(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	return filepath.Join(filepath.Dir(file), "..", "..", "test-files", "test_vault_files.zip")
}

// Uploaded bundles reach the recovery intact, as in the CLI: the two-round v4 bundles recover the
// current round, which the .dr links give and the manifest's currentRequestId agrees with, in the
// vault list and in the recovery.
func TestUpload_VSBundle_UsesManifest(t *testing.T) {
	scenario := vsbundletest.NewScenario(t, 4)
	srv := newTestServer(t)
	files := bundleForm(t, scenario)

	rec := postForm(t, srv, "/api/list-vaults", files, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), scenario.VaultID)
	requireNoRequestFiles(t, srv)

	res := postRecover(t, srv, files, scenario.VaultID)
	require.True(t, res.Success, res.ErrorMessage)
	require.Equal(t, hex.EncodeToString(leftPadTo32Bytes(scenario.Current.Secret)), res.EcdsaPrivateKey)
	require.Empty(t, res.Warnings, "the manifest is used and every file matches it")
	requireNoRequestFiles(t, srv)
}

// A manifest this tool cannot read is reported through the API, with the error it explains.
// With unlinked rounds nothing left orders them, so the recovery asks for a request ID.
func TestUpload_VSBundle_UnsupportedManifestIsReported(t *testing.T) {
	scenario := vsbundletest.NewUnlinkedScenario(t, 5)
	srv := newTestServer(t)

	res := postRecover(t, srv, bundleForm(t, scenario), scenario.VaultID)
	require.False(t, res.Success)
	require.Contains(t, res.ErrorMessage, "-request-id")
	all := strings.Join(res.Warnings, "\n")
	require.Contains(t, all, "[manifest.ignored] backup-signer1.zip: ignoring manifest.json")
	require.Contains(t, all, "[manifest.ignored] backup-signer2.zip: ignoring manifest.json")
	require.Contains(t, all, "format version 5 is newer than this tool reads")
	requireNoRequestFiles(t, srv)
}

// Two unlinked rounds that both have enough shares stop the recovery whatever the manifest names.
// The page has no request ID field, so the error names both rounds, the manifest's choice as a
// hint, and points to the command-line tool's -request-id.
func TestUpload_VSBundle_UnlinkedRoundsAreAmbiguous(t *testing.T) {
	for _, hint := range []string{vsbundletest.OldRequestID, vsbundletest.CurrentRequestID} {
		t.Run("manifest names "+hint, func(t *testing.T) {
			scenario := vsbundletest.NewUnlinkedScenario(t, 4)
			for i := range scenario.Manifests {
				scenario.Manifests[i].Vaults[0].CurrentRequestID = hint
			}
			srv := newTestServer(t)

			res := postRecover(t, srv, bundleForm(t, scenario), scenario.VaultID)
			require.False(t, res.Success)
			require.Empty(t, res.EcdsaPrivateKey)
			require.Contains(t, res.ErrorMessage, recoverypipeline.ErrAmbiguousRootRequestID.Error())
			require.Contains(t, res.ErrorMessage, fmt.Sprintf("(candidates: %s, %s)", vsbundletest.OldRequestID, vsbundletest.CurrentRequestID))
			require.Contains(t, res.ErrorMessage, "the bundle manifest suggests "+hint)
			require.Contains(t, res.ErrorMessage, "run the command-line tool with -request-id")
			requireNoRequestFiles(t, srv)
		})
	}
}

// A legacy ZIP uploaded with the bundles is still extracted (its JSON files are skipped here, as
// no mnemonic is sent for them), while the bundles stay intact.
func TestUpload_VSBundleWithLegacyZip(t *testing.T) {
	scenario := vsbundletest.NewScenario(t, 4)
	srv := newTestServer(t)
	files := append(bundleForm(t, scenario), formFile{field: "files", path: legacyZipPath(t)})

	res := postRecover(t, srv, files, scenario.VaultID)
	require.True(t, res.Success, res.ErrorMessage)
	require.Equal(t, hex.EncodeToString(leftPadTo32Bytes(scenario.Current.Secret)), res.EcdsaPrivateKey)
	require.Empty(t, res.Warnings)
	requireNoRequestFiles(t, srv)
}

// The ZIP preview lists a bundle's .dr files by their path in the archive (which names the
// signer, so the two bundles' files stay apart) and not its manifest.json, which needs no
// mnemonic. A legacy ZIP is listed as before.
func TestListZipFiles_VSBundle(t *testing.T) {
	scenario := vsbundletest.NewScenario(t, 4)
	srv := newTestServer(t)

	var files []formFile
	for _, p := range scenario.WriteZips(t, t.TempDir()) {
		files = append(files, formFile{field: "zipFile", path: p})
	}
	files = append(files, formFile{field: "zipFile", path: legacyZipPath(t)})

	rec := postForm(t, srv, "/api/list-zip-files", files, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var names []string
	require.NoError(t, json.NewDecoder(io.Reader(rec.Body)).Decode(&names))

	var want []string
	for _, m := range scenario.Manifests {
		for _, f := range m.Vaults[0].Files {
			want = append(want, f.Path)
		}
	}
	require.Subset(t, names, want)
	require.NotContains(t, names, "manifest.json")
	var legacy int
	for _, n := range names {
		if strings.HasSuffix(n, ".json") {
			legacy++
		}
	}
	require.Equal(t, 3, legacy, "the legacy ZIP's JSON files are listed: %v", names)
	require.Len(t, names, len(want)+legacy)
	requireNoRequestFiles(t, srv)
}

// A bundle whose only share the signer left out as file-too-large has no .dr file to list, so the
// page has no signer to select and never reaches the recovery that would report it. The preview's
// error comes back as JSON with the manifest's warning, naming the file and the reason.
func TestListZipFiles_VSBundleWithOnlyAnAbsentShareIsReported(t *testing.T) {
	scenario := vsbundletest.NewScenario(t, 4)
	m := scenario.Manifests[0]
	absent := m.Vaults[0].Files[1]
	absent.NotInArchive = true
	absent.Problems = []string{"file-too-large"}
	m.Vaults[0].Files = []vsbundletest.File{absent}
	zipPath := vsbundletest.WriteZip(t, filepath.Join(t.TempDir(), "backup-signer1.zip"), m.JSON(t), m.Vaults)
	srv := newTestServer(t)

	rec := postForm(t, srv, "/api/list-zip-files", []formFile{{field: "zipFile", path: zipPath}}, nil)
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	var body ErrorWithWarnings
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Contains(t, body.Error, "No JSON or .dr files found")
	require.Len(t, body.Warnings, 1, "%v", body.Warnings)
	w := body.Warnings[0]
	require.True(t, strings.HasPrefix(w, "[bundle.file-problem] backup-signer1.zip: "), w)
	require.Contains(t, w, absent.Path)
	require.Contains(t, w, "file-too-large (it was over the signer's size limit and left out of the bundle)")
	requireNoRequestFiles(t, srv)
}

// A bundle file replaced by one that does not decrypt stops the vault listing, the page's first
// step. The error comes back as JSON with the warning that names the file, so the page can show
// why.
func TestListVaults_UndecryptableBundleFileIsReported(t *testing.T) {
	scenario := vsbundletest.NewScenario(t, 4)
	other, _ := vsbundletest.NewKey(t)
	f := &scenario.Manifests[0].Vaults[0].Files[1]
	f.ArchiveData = scenario.Current.ShareFile(t, other.EncapsulationKey(), 0, scenario.VaultID,
		scenario.Manifests[0].SignerID, vsbundletest.CurrentRequestID, scenario.CurrentPrevious).Data
	srv := newTestServer(t)

	rec := postForm(t, srv, "/api/list-vaults", bundleForm(t, scenario), nil)
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	var body ErrorWithWarnings
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Contains(t, body.Error, "wrong private key or corrupted file")
	require.True(t, slices.ContainsFunc(body.Warnings, func(w string) bool {
		return strings.HasPrefix(w, "[bundle.file-mismatch] backup-signer1.zip: ") && strings.Contains(w, f.Path)
	}), "%v", body.Warnings)
	requireNoRequestFiles(t, srv)
}
